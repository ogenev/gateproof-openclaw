import crypto from "node:crypto";

import { resolveStableEmitterIdentity } from "./emitter-identity.js";
import { registerTargetIdentity } from "./target-identity.js";

const SIGNAL_KIND_POLICY_OVERRIDE = "policy_override";
const POLICY_EVENT_SCHEMA_VERSION_V2 = "gateproof-policy-event-v2";

function ensureNonEmptyString(value, fieldName) {
  if (typeof value !== "string" || value.trim().length === 0) {
    throw new Error(`${fieldName} must be a non-empty string`);
  }
  return value.trim();
}

function visibleTargetId(targetIdentity) {
  if (typeof targetIdentity?.targetId !== "string" || targetIdentity.targetId.trim().length === 0) {
    return null;
  }
  if (targetIdentity?.targetRef && targetIdentity?.explicitLink === false) {
    return null;
  }
  return targetIdentity.targetId.trim();
}

function buildOverrideDecisionSnapshot(allow, askResolution, createdAtMs) {
  return {
    view: "local",
    authorizeDecision: allow ? "ALLOW" : "DENY",
    decision: allow ? "allow" : "deny",
    score: allow ? 100 : 0,
    confidence: 95,
    sampleSize: 0,
    uniqueEmitters: 1,
    directOverride: {
      decision: allow ? "allow" : "deny",
      source: askResolution.action,
      observedAt: new Date(createdAtMs).toISOString(),
      expiresAt:
        Number.isInteger(askResolution.expiresAtMs) && askResolution.expiresAtMs > 0
          ? new Date(askResolution.expiresAtMs).toISOString()
          : null,
    },
    evidence: {
      positiveCount: allow ? 1 : 0,
      negativeCount: allow ? 0 : 1,
      neutralCount: 0,
      ignoredSignalCount: 0,
      stale: false,
      conflicts: false,
      latencyViolations: 0,
      costViolations: 0,
      retriesViolations: 0,
      latestObservedAt: new Date(createdAtMs).toISOString(),
      oldestObservedAt: new Date(createdAtMs).toISOString(),
      topPositive: [],
      topNegative: [],
    },
    why: [`Operator recorded ${askResolution.action} as a local policy override.`],
  };
}

function buildPolicyEvent({ config, targetIdentity, mapping, askResolution, createdAtMs, callKey, sessionKey }) {
  const emitterIdentity = resolveStableEmitterIdentity(config ?? {});
  return {
    eventId: crypto.randomUUID(),
    schemaVersion: POLICY_EVENT_SCHEMA_VERSION_V2,
    issuedAt: new Date(createdAtMs).toISOString(),
    eventType: SIGNAL_KIND_POLICY_OVERRIDE,
    emitter: {
      emitterId: emitterIdentity.emitterId,
    },
    target: {
      targetId: visibleTargetId(targetIdentity),
      targetRef: targetIdentity.targetRef ?? null,
      verificationState: targetIdentity.verificationState ?? null,
    },
    context: {
      contextTag: ensureNonEmptyString(mapping.contextTag, "mapping.contextTag"),
      capability: mapping.capability ?? null,
      taskType: mapping.taskType ?? null,
      riskTier: mapping.riskTier ?? null,
      constraints: mapping.constraints ?? null,
    },
    decision: askResolution.allow === true ? "allow" : "deny",
    reason: askResolution.action,
    expiresAtU64:
      Number.isInteger(askResolution.expiresAtMs) && askResolution.expiresAtMs > 0
        ? askResolution.expiresAtMs
        : null,
    details: {
      callKey,
      sessionKey: sessionKey ?? null,
      ttlSeconds: askResolution.ttlSeconds ?? null,
      persistedOverride: askResolution.persistedOverride ?? false,
      userApproved: askResolution.userApproved ?? false,
    },
  };
}

function buildPolicyOverrideSignal({
  event,
  targetIdentity,
  mapping,
  toolName,
  askResolution,
  decisionSnapshot,
}) {
  const allow = askResolution.allow === true;
  return {
    schemaVersion: "gateproof-signal-v2",
    signalId: `${event.eventId}:${SIGNAL_KIND_POLICY_OVERRIDE}`,
    signalKind: SIGNAL_KIND_POLICY_OVERRIDE,
    sourceEventId: event.eventId,
    emitterId: event.emitter.emitterId,
    targetKey: ensureNonEmptyString(targetIdentity.targetKey, "targetIdentity.targetKey"),
    targetId: visibleTargetId(targetIdentity),
    targetRef: targetIdentity.targetRef ?? null,
    toolName: ensureNonEmptyString(toolName, "toolName"),
    contextTag: ensureNonEmptyString(mapping.contextTag, "mapping.contextTag"),
    capability: mapping.capability ?? null,
    taskType: mapping.taskType ?? null,
    riskTier: mapping.riskTier ?? null,
    decision: allow ? "allow" : "deny",
    outcomeStatus: "policy_override",
    signalScore: allow ? 100 : 0,
    confidence: 95,
    polarity: allow ? 1 : -1,
    observedAt: event.issuedAt,
    details: {
      userApproved: askResolution.userApproved === true,
      observation: null,
      receiptConstraints: mapping.constraints ?? null,
      sharingMode: "local_only",
      sharingRedacted: false,
      emitterVerificationLevel: "self_asserted",
      targetVerificationState: targetIdentity.verificationState ?? null,
      askAction: {
        action: askResolution.action,
        ttlSeconds: askResolution.ttlSeconds ?? null,
        expiresAtU64: askResolution.expiresAtMs ?? null,
        persistedOverride: askResolution.persistedOverride ?? false,
        userApproved: askResolution.userApproved ?? false,
      },
      decisionSnapshot,
      whySnapshot: Array.isArray(decisionSnapshot.why) ? decisionSnapshot.why : null,
      policyEventId: event.eventId,
    },
  };
}

export function persistAskActionOverride(input) {
  const payload = input ?? {};
  const createdAtMs =
    Number.isInteger(payload.createdAtMs) && payload.createdAtMs > 0
      ? payload.createdAtMs
      : Date.now();
  const askResolution = payload.askResolution ?? {};
  const toolName = ensureNonEmptyString(payload.toolName, "toolName");
  const callKey = ensureNonEmptyString(payload.callKey, "callKey");
  const targetIdentity = payload.targetIdentity ?? {};
  const config = payload.config ?? {};
  const trustStore = payload.trustStore;
  const mapping = payload.mapping ?? {};

  registerTargetIdentity(trustStore, targetIdentity, "ask-action");

  const decisionSnapshot = buildOverrideDecisionSnapshot(askResolution.allow === true, askResolution, createdAtMs);
  const event = buildPolicyEvent({
    config,
    targetIdentity,
    mapping,
    askResolution,
    createdAtMs,
    callKey,
    sessionKey: payload.sessionKey,
  });
  const signal = buildPolicyOverrideSignal({
    event,
    targetIdentity,
    mapping,
    toolName,
    askResolution,
    decisionSnapshot,
  });

  trustStore.insertPolicyEvent({
    eventId: event.eventId,
      eventType: event.eventType,
      emitterId: event.emitter.emitterId,
    targetKey: targetIdentity.targetKey,
    targetId: visibleTargetId(targetIdentity),
    targetRef: targetIdentity.targetRef ?? null,
    contextTag: event.context.contextTag,
    capability: event.context.capability ?? null,
    taskType: event.context.taskType ?? null,
    riskTier: event.context.riskTier ?? null,
    decision: event.decision,
    expiresAt: event.expiresAtU64,
    createdAt: createdAtMs,
    event,
  });
  trustStore.insertSignal({
    sourceId: event.eventId,
    signal,
  });

  return {
    policyEvent: event,
    signal,
  };
}
