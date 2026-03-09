import crypto from "node:crypto";

import { authorizeLocalSignals } from "./decision-engine.js";
import { persistAskActionOverride } from "./local-overrides.js";
import { filterSignalsByTrustCircle, listTrustCircleMembers } from "./trust-circles.js";
import { resolveCanonicalTargetIdentity, resolveTargetIdentity } from "./target-identity.js";

export const TRUST_WORKFLOW_ACTION_TRUST = "trust";
export const TRUST_WORKFLOW_ACTION_BLOCK = "block";
export const TRUST_WORKFLOW_ACTION_ENDORSE = "endorse";
export const TRUST_WORKFLOW_ACTION_STATUS = "status";
export const TRUST_WORKFLOW_ACTION_CONFIRM = "confirm";
export const TRUST_WORKFLOW_ACTION_CANCEL = "cancel";

const TRUST_WORKFLOW_ACTIONS = new Set([
  TRUST_WORKFLOW_ACTION_TRUST,
  TRUST_WORKFLOW_ACTION_BLOCK,
  TRUST_WORKFLOW_ACTION_ENDORSE,
  TRUST_WORKFLOW_ACTION_STATUS,
  TRUST_WORKFLOW_ACTION_CONFIRM,
  TRUST_WORKFLOW_ACTION_CANCEL,
]);

const TRUST_WORKFLOW_CONFIG_KEYS = new Set(["confirmationTtlSeconds"]);
const WORKFLOW_TICKET_TYPE_MUTATION = "gateproof.trustWorkflow.mutation.v2";
const DEFAULT_CONFIRMATION_TTL_SECONDS = 300;
const MIN_CONFIRMATION_TTL_SECONDS = 30;
const MAX_CONFIRMATION_TTL_SECONDS = 86_400;
const MIN_STATUS_LIMIT = 1;
const MAX_STATUS_LIMIT = 100;
const DEFAULT_STATUS_LIMIT = 20;

function isRecord(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function ensureRecord(value, fieldName) {
  if (!isRecord(value)) {
    throw new Error(`${fieldName} must be an object`);
  }
  return value;
}

function ensureKnownKeys(value, allowedKeys, fieldName) {
  for (const key of Object.keys(value)) {
    if (!allowedKeys.has(key)) {
      throw new Error(`${fieldName}.${key} is not supported`);
    }
  }
}

function ensureNonEmptyString(value, fieldName) {
  if (typeof value !== "string" || value.trim().length === 0) {
    throw new Error(`${fieldName} must be a non-empty string`);
  }
  return value.trim();
}

function normalizeStatusLimit(value) {
  if (value === undefined || value === null) {
    return DEFAULT_STATUS_LIMIT;
  }
  if (!Number.isInteger(value)) {
    throw new Error("gateproofTrustAction.limit must be an integer when set");
  }
  if (value < MIN_STATUS_LIMIT || value > MAX_STATUS_LIMIT) {
    throw new Error(
      `gateproofTrustAction.limit must be between ${MIN_STATUS_LIMIT} and ${MAX_STATUS_LIMIT}`,
    );
  }
  return value;
}

export function parseTrustWorkflowPolicy(pluginConfigRaw) {
  const pluginConfig = ensureRecord(pluginConfigRaw ?? {}, "pluginConfig");
  const trustWorkflowsRaw = pluginConfig.trustWorkflows;
  if (trustWorkflowsRaw === undefined || trustWorkflowsRaw === null) {
    return {
      confirmationTtlSeconds: DEFAULT_CONFIRMATION_TTL_SECONDS,
    };
  }
  const trustWorkflows = ensureRecord(trustWorkflowsRaw, "pluginConfig.trustWorkflows");
  ensureKnownKeys(trustWorkflows, TRUST_WORKFLOW_CONFIG_KEYS, "pluginConfig.trustWorkflows");
  const rawTtlSeconds = trustWorkflows.confirmationTtlSeconds;
  if (rawTtlSeconds === undefined || rawTtlSeconds === null) {
    return {
      confirmationTtlSeconds: DEFAULT_CONFIRMATION_TTL_SECONDS,
    };
  }
  if (!Number.isInteger(rawTtlSeconds)) {
    throw new Error("pluginConfig.trustWorkflows.confirmationTtlSeconds must be an integer");
  }
  if (
    rawTtlSeconds < MIN_CONFIRMATION_TTL_SECONDS ||
    rawTtlSeconds > MAX_CONFIRMATION_TTL_SECONDS
  ) {
    throw new Error(
      `pluginConfig.trustWorkflows.confirmationTtlSeconds must be between ${MIN_CONFIRMATION_TTL_SECONDS} and ${MAX_CONFIRMATION_TTL_SECONDS}`,
    );
  }
  return {
    confirmationTtlSeconds: rawTtlSeconds,
  };
}

export function readTrustWorkflowActionInput(event, ctx) {
  if (event && typeof event === "object" && event.gateproofTrustAction) {
    return event.gateproofTrustAction;
  }
  if (ctx && typeof ctx === "object" && ctx.gateproofTrustAction) {
    return ctx.gateproofTrustAction;
  }
  return undefined;
}

function normalizeOverrideAction(actionRaw) {
  const action = ensureRecord(actionRaw, "gateproofTrustAction");
  return {
    action: ensureNonEmptyString(action.action, "gateproofTrustAction.action").toLowerCase(),
    target: {
      targetId:
        typeof action.targetPrincipalId === "string" && action.targetPrincipalId.trim().length > 0
          ? action.targetPrincipalId.trim()
          : typeof action.targetId === "string" && action.targetId.trim().length > 0
            ? action.targetId.trim()
            : undefined,
      targetRef:
        typeof action.targetRef === "string" && action.targetRef.trim().length > 0
          ? action.targetRef.trim()
          : undefined,
      displayName:
        typeof action.displayName === "string" && action.displayName.trim().length > 0
          ? action.displayName.trim()
          : undefined,
    },
    mapping: {
      contextTag: ensureNonEmptyString(action.contextTag, "gateproofTrustAction.contextTag"),
      capability:
        typeof action.capability === "string" && action.capability.trim().length > 0
          ? action.capability.trim()
          : undefined,
      taskType:
        typeof action.taskType === "string" && action.taskType.trim().length > 0
          ? action.taskType.trim()
          : undefined,
      riskTier:
        typeof action.riskTier === "string" && action.riskTier.trim().length > 0
          ? action.riskTier.trim()
          : "high",
      constraints: isRecord(action.constraints) ? action.constraints : undefined,
    },
    ttlSeconds:
      action.ttlSeconds === undefined || action.ttlSeconds === null
        ? undefined
        : Number(action.ttlSeconds),
  };
}

export function normalizeTrustWorkflowAction(actionRaw) {
  const action = ensureRecord(actionRaw, "gateproofTrustAction");
  const actionName = ensureNonEmptyString(action.action, "gateproofTrustAction.action").toLowerCase();
  if (!TRUST_WORKFLOW_ACTIONS.has(actionName)) {
    throw new Error(
      `gateproofTrustAction.action must be one of: ${Array.from(TRUST_WORKFLOW_ACTIONS.values()).join(", ")}`,
    );
  }

  if (actionName === TRUST_WORKFLOW_ACTION_TRUST || actionName === TRUST_WORKFLOW_ACTION_BLOCK) {
    return normalizeOverrideAction({ ...action, action: actionName });
  }

  if (actionName === TRUST_WORKFLOW_ACTION_ENDORSE) {
    return {
      action: TRUST_WORKFLOW_ACTION_ENDORSE,
      emitterPrincipalId: ensureNonEmptyString(
        action.emitterPrincipalId ?? action.endorserPrincipalId,
        "gateproofTrustAction.emitterPrincipalId",
      ),
      trustCircle:
        typeof action.trustCircle === "string" && action.trustCircle.trim().length > 0
          ? action.trustCircle.trim()
          : "myContacts",
      displayName:
        typeof action.displayName === "string" && action.displayName.trim().length > 0
          ? action.displayName.trim()
          : undefined,
    };
  }

  if (actionName === TRUST_WORKFLOW_ACTION_STATUS) {
    return {
      action: TRUST_WORKFLOW_ACTION_STATUS,
      target: {
        targetId:
          typeof action.targetPrincipalId === "string" && action.targetPrincipalId.trim().length > 0
            ? action.targetPrincipalId.trim()
            : typeof action.targetId === "string" && action.targetId.trim().length > 0
              ? action.targetId.trim()
              : undefined,
        targetRef:
          typeof action.targetRef === "string" && action.targetRef.trim().length > 0
            ? action.targetRef.trim()
            : undefined,
      },
      contextTag: ensureNonEmptyString(action.contextTag, "gateproofTrustAction.contextTag"),
      riskTier:
        typeof action.riskTier === "string" && action.riskTier.trim().length > 0
          ? action.riskTier.trim()
          : "high",
      limit: normalizeStatusLimit(action.limit),
    };
  }

  return {
    action: actionName,
    ticket: ensureNonEmptyString(action.ticket, "gateproofTrustAction.ticket"),
  };
}

function issueMutationTicket({ trustStore, mutation, confirmationTtlSeconds, nowMs }) {
  const ticket = crypto.randomUUID();
  const expiresAt = nowMs + confirmationTtlSeconds * 1000;
  trustStore.insertWorkflowTicket({
    ticket,
    ticketType: WORKFLOW_TICKET_TYPE_MUTATION,
    payload: mutation,
    source: mutation.kind,
    createdAt: nowMs,
    expiresAt,
  });
  return { ticket, expiresAt };
}

function buildMutationPrompt(mutation, ticketInfo) {
  return {
    type: "gateproof.trustWorkflow.prompt.v2",
    ticket: ticketInfo.ticket,
    expiresAtU64: ticketInfo.expiresAt,
    mutation,
    actions: [TRUST_WORKFLOW_ACTION_CONFIRM, TRUST_WORKFLOW_ACTION_CANCEL],
  };
}

function buildStatusResult({
  action,
  trustStore,
  config,
  trustCirclePolicy,
}) {
  const targetIdentity = resolveTargetIdentity(config, {}, action.target);
  const canonicalTargetIdentity = resolveCanonicalTargetIdentity(trustStore, targetIdentity);
  const allSignals = trustStore.listNormalizedSignals({
    targetKey: canonicalTargetIdentity.targetKey,
    contextTag: action.contextTag,
    limit: action.limit,
  });
  const trustedSignals = filterSignalsByTrustCircle(
    trustCirclePolicy,
    config.decider,
    trustStore,
    allSignals,
  );
  const evaluation = authorizeLocalSignals({
    policy: {
      riskTier: action.riskTier,
    },
    signals: trustedSignals,
    ignoredSignalCount: Math.max(allSignals.length - trustedSignals.length, 0),
  });
  return {
    type: "gateproof.trustWorkflow.statusResult.v2",
    target: {
      targetKey: canonicalTargetIdentity.targetKey,
      targetId: canonicalTargetIdentity.targetId ?? null,
      targetRef: canonicalTargetIdentity.targetRef ?? null,
    },
    contextTag: action.contextTag,
    trustCirclePreset: trustCirclePolicy.default,
    trustedEmitters: listTrustCircleMembers(
      trustCirclePolicy,
      config.decider,
      trustStore,
    ),
    authorize: evaluation,
  };
}

function applyMutation({ trustStore, mutation, config, sharingPolicy, nowMs }) {
  if (mutation.kind === TRUST_WORKFLOW_ACTION_ENDORSE) {
    trustStore.upsertTrustedEmitter({
      principalId: mutation.emitterPrincipalId,
      trustCircle: mutation.trustCircle,
      displayName: mutation.displayName,
      source: "workflow:endorse",
      createdAt: nowMs,
      updatedAt: nowMs,
    });
    return {
      kind: mutation.kind,
      applied: true,
      emitterPrincipalId: mutation.emitterPrincipalId,
      trustCircle: mutation.trustCircle,
    };
  }

  const askResolution =
    mutation.kind === TRUST_WORKFLOW_ACTION_TRUST
      ? {
          allow: true,
          action: "workflow_trust",
          ttlSeconds: mutation.ttlSeconds ?? null,
          expiresAtMs:
            Number.isInteger(mutation.ttlSeconds) && mutation.ttlSeconds > 0
              ? nowMs + mutation.ttlSeconds * 1000
              : null,
          userApproved: true,
          persistedOverride: true,
        }
      : {
          allow: false,
          action: "workflow_block",
          userApproved: false,
          persistedOverride: true,
        };

  persistAskActionOverride({
    config,
    trustStore,
    sharingPolicy,
    mapping: mutation.mapping,
    targetIdentity: mutation.targetIdentity,
    toolName: mutation.toolName ?? "gateproof.workflow",
    callKey: `workflow:${mutation.kind}:${mutation.targetIdentity.targetKey}:${mutation.mapping.contextTag}`,
    sessionKey: `workflow:${mutation.kind}`,
    createdAtMs: nowMs,
    askResolution,
  });
  return {
    kind: mutation.kind,
    applied: true,
    target: mutation.targetIdentity,
    contextTag: mutation.mapping.contextTag,
  };
}

export function handleTrustWorkflowAction({
  actionInput,
  trustStore,
  config,
  sharingPolicy,
  trustWorkflowPolicy,
  trustCirclePolicy,
}) {
  if (actionInput === undefined) {
    return undefined;
  }
  trustStore.pruneExpiredWorkflowTickets({ nowMs: Date.now() });
  const action = normalizeTrustWorkflowAction(actionInput);
  const nowMs = Date.now();

  if (action.action === TRUST_WORKFLOW_ACTION_STATUS) {
    return {
      block: true,
      blockReason: "GateProof workflow status handled",
      gateproofTrustWorkflow: buildStatusResult({
        action,
        trustStore,
        config,
        trustCirclePolicy,
      }),
    };
  }

  if (action.action === TRUST_WORKFLOW_ACTION_TRUST || action.action === TRUST_WORKFLOW_ACTION_BLOCK) {
    const mutation = {
      kind: action.action,
      targetIdentity: resolveTargetIdentity(config, {}, action.target),
      mapping: action.mapping,
      ttlSeconds:
        Number.isInteger(action.ttlSeconds) && action.ttlSeconds > 0 ? action.ttlSeconds : null,
    };
    const ticketInfo = issueMutationTicket({
      trustStore,
      mutation,
      confirmationTtlSeconds: trustWorkflowPolicy.confirmationTtlSeconds,
      nowMs,
    });
    return {
      block: true,
      blockReason: `GateProof ${mutation.kind.toUpperCase()} confirmation required`,
      gateproofTrustWorkflow: buildMutationPrompt(mutation, ticketInfo),
    };
  }

  if (action.action === TRUST_WORKFLOW_ACTION_ENDORSE) {
    const mutation = {
      kind: action.action,
      emitterPrincipalId: action.emitterPrincipalId,
      trustCircle: action.trustCircle,
      displayName: action.displayName ?? null,
    };
    const ticketInfo = issueMutationTicket({
      trustStore,
      mutation,
      confirmationTtlSeconds: trustWorkflowPolicy.confirmationTtlSeconds,
      nowMs,
    });
    return {
      block: true,
      blockReason: "GateProof ENDORSE confirmation required",
      gateproofTrustWorkflow: buildMutationPrompt(mutation, ticketInfo),
    };
  }

  const ticketRecord = trustStore.consumeWorkflowTicket({
    ticket: action.ticket,
    nowMs,
  });
  if (!ticketRecord || ticketRecord.ticketType !== WORKFLOW_TICKET_TYPE_MUTATION) {
    throw new Error("invalid or expired GateProof trust workflow ticket");
  }
  const mutation = ensureRecord(ticketRecord.payload, "workflow ticket payload");

  if (action.action === TRUST_WORKFLOW_ACTION_CANCEL) {
    return {
      block: true,
      blockReason: "GateProof workflow canceled",
      gateproofTrustWorkflow: {
        type: "gateproof.trustWorkflow.result.v2",
        action: TRUST_WORKFLOW_ACTION_CANCEL,
        ticket: action.ticket,
        applied: false,
        mutation,
      },
    };
  }

  const applied = applyMutation({
    trustStore,
    mutation,
    config,
    sharingPolicy,
    nowMs,
  });
  return {
    block: true,
    blockReason: `GateProof ${String(mutation.kind ?? "workflow").toUpperCase()} applied`,
    gateproofTrustWorkflow: {
      type: "gateproof.trustWorkflow.result.v2",
      action: TRUST_WORKFLOW_ACTION_CONFIRM,
      ticket: action.ticket,
      applied: true,
      mutation: applied,
    },
  };
}
