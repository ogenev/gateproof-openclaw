import crypto from "node:crypto";

import {
  buildReceiptSigner,
  canonicalizeJson,
  computeCanonicalJsonHash,
  resolveStableEmitterIdentity,
} from "./emitter-identity.js";

export const RECEIPT_SCHEMA_VERSION_V2 = "gateproof-receipt-v2";
export const RECEIPT_INVALIDATION_SCHEMA_VERSION_V2 = "gateproof-receipt-invalidation-v2";

const DECISIONS = new Set(["allow", "ask", "deny"]);
const RISK_TIERS = new Set(["low", "medium", "high", "critical"]);
const SIGNAL_KINDS = new Set(["execution_outcome", "policy_override"]);
const EMITTER_TYPES = new Set(["runtime", "gateway", "device", "service"]);
const VERIFICATION_LEVELS = new Set(["self_asserted", "verified", "attested"]);
const SHARING_MODES = new Set(["local_only", "aggregate", "receipt"]);
const SIGNATURE_ALGORITHMS = new Set(["ed25519", "secp256k1_eip191"]);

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

function ensureIsoDateTimeString(value, fieldName) {
  const normalized = ensureNonEmptyString(value, fieldName);
  const parsed = Date.parse(normalized);
  if (!Number.isFinite(parsed)) {
    throw new Error(`${fieldName} must be an RFC 3339 date-time string`);
  }
  const dateTimePattern = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$/;
  if (!dateTimePattern.test(normalized)) {
    throw new Error(`${fieldName} must be an RFC 3339 date-time string`);
  }
  return normalized;
}

function normalizeDecision(value) {
  const decision = ensureNonEmptyString(value, "decision").toLowerCase();
  if (!DECISIONS.has(decision)) {
    throw new Error("decision must be one of: allow, ask, deny");
  }
  return decision;
}

function normalizeRiskTier(value) {
  if (typeof value !== "string" || value.trim().length === 0) {
    return undefined;
  }
  const normalized = value.trim().toLowerCase();
  if (!RISK_TIERS.has(normalized)) {
    return undefined;
  }
  return normalized;
}

function normalizeSharingMode(value) {
  const normalized = ensureNonEmptyString(value ?? "local_only", "sharing.mode").toLowerCase();
  if (!SHARING_MODES.has(normalized)) {
    throw new Error(`sharing.mode must be one of: ${Array.from(SHARING_MODES.values()).join(", ")}`);
  }
  return normalized;
}

function normalizeEmitterType(value) {
  const normalized = ensureNonEmptyString(value ?? "runtime", "config.emitterType").toLowerCase();
  if (!EMITTER_TYPES.has(normalized)) {
    throw new Error(`config.emitterType must be one of: ${Array.from(EMITTER_TYPES.values()).join(", ")}`);
  }
  return normalized;
}

function normalizeVerificationLevel(value, fieldName) {
  const normalized = ensureNonEmptyString(value ?? "self_asserted", fieldName).toLowerCase();
  if (!VERIFICATION_LEVELS.has(normalized)) {
    throw new Error(`${fieldName} must be one of: ${Array.from(VERIFICATION_LEVELS.values()).join(", ")}`);
  }
  return normalized;
}

function hashValue(value) {
  return computeCanonicalJsonHash(value);
}

function buildContext(mapping) {
  const context = {
    contextTag: ensureNonEmptyString(mapping?.contextTag, "mapping.contextTag"),
  };
  if (typeof mapping?.capability === "string" && mapping.capability.trim().length > 0) {
    context.capability = mapping.capability.trim();
  }
  if (typeof mapping?.taskType === "string" && mapping.taskType.trim().length > 0) {
    context.taskType = mapping.taskType.trim();
  }
  const riskTier = normalizeRiskTier(mapping?.riskTier);
  if (riskTier) {
    context.riskTier = riskTier;
  }
  if (isRecord(mapping?.constraints) && Object.keys(mapping.constraints).length > 0) {
    context.constraints = { ...mapping.constraints };
  }
  return context;
}

function normalizeError(error) {
  if (error === undefined || error === null) {
    return null;
  }
  if (typeof error === "string") {
    return error;
  }
  if (error instanceof Error) {
    return {
      name: error.name,
      message: error.message,
      stack: error.stack ?? null,
    };
  }
  return error;
}

function deriveOutcomeStatus(decision, error) {
  if (decision === "deny") {
    return "policy_denied";
  }
  const normalizedError = normalizeError(error);
  if (normalizedError === null) {
    return "success";
  }
  const message =
    typeof normalizedError === "string"
      ? normalizedError
      : typeof normalizedError?.message === "string"
        ? normalizedError.message
        : "";
  if (/timeout|timed out/i.test(message)) {
    return "timeout";
  }
  return "fail";
}

function deriveBaseQualityScore(outcomeStatus) {
  switch (outcomeStatus) {
    case "success":
      return 90;
    case "partial":
      return 65;
    case "blocked":
    case "policy_denied":
      return 0;
    case "timeout":
      return 10;
    case "fail":
    default:
      return 20;
  }
}

function readCostMicrousd(value) {
  if (typeof value !== "number" || !Number.isFinite(value) || value < 0) {
    return undefined;
  }
  return Math.round(value * 1_000_000);
}

function readQualityScore(value) {
  if (!Number.isFinite(value)) {
    return undefined;
  }
  const normalized = Math.round(value);
  if (normalized < 0 || normalized > 100) {
    return undefined;
  }
  return normalized;
}

function extractQualityScore(result, outcomeStatus) {
  const sources = [
    result?.outcome,
    result?.gateproofOutcome,
    result?.metrics,
    result?.usage,
    result?.gateproofMetrics,
  ];
  for (const source of sources) {
    if (!isRecord(source)) {
      continue;
    }
    const qualityScore = readQualityScore(
      source.qualityScore ?? source.quality ?? source.quality_score ?? source.successScore ?? source.success_score,
    );
    if (qualityScore !== undefined) {
      return qualityScore;
    }
  }
  return deriveBaseQualityScore(outcomeStatus);
}

function extractObservation({ toolName, params, result, error }) {
  const observation = {
    requestHash: hashValue({
      toolName: ensureNonEmptyString(toolName, "toolName"),
      params: params ?? {},
    }),
    responseHash: hashValue({
      result: result === undefined ? null : result,
      error: normalizeError(error),
    }),
  };

  const sources = [result?.metrics, result?.usage, result?.gateproofMetrics];
  for (const source of sources) {
    if (!isRecord(source)) {
      continue;
    }
    const latencyMs = source.latencyMs ?? source.durationMs ?? source.latency_ms ?? source.duration_ms;
    if (
      observation.latencyMs === undefined &&
      typeof latencyMs === "number" &&
      Number.isFinite(latencyMs) &&
      latencyMs >= 0
    ) {
      observation.latencyMs = Math.trunc(latencyMs);
    }

    const costMicrousd = readCostMicrousd(source.costUsd ?? source.cost_usd);
    if (observation.costMicrousd === undefined && costMicrousd !== undefined) {
      observation.costMicrousd = costMicrousd;
    }

    const retries = source.retries ?? source.retryCount ?? source.retry_count;
    if (observation.retries === undefined && Number.isInteger(retries) && retries >= 0) {
      observation.retries = retries;
    }
  }

  return observation;
}

function deriveIncidentCode(outcomeStatus, error) {
  if (outcomeStatus === "timeout") {
    return "tool_timeout";
  }
  if (outcomeStatus === "fail") {
    const normalizedError = normalizeError(error);
    if (typeof normalizedError?.name === "string" && normalizedError.name.trim().length > 0) {
      return normalizedError.name.trim();
    }
    return "tool_error";
  }
  if (outcomeStatus === "policy_denied") {
    return "policy_denied";
  }
  return undefined;
}

function buildEmitter(config, sharingPolicy, emitterIdentity) {
  const emitter = {
    emitterId: ensureNonEmptyString(emitterIdentity?.emitterId, "emitterIdentity.emitterId"),
    emitterType: normalizeEmitterType(config?.emitterType),
    verificationLevel: normalizeVerificationLevel(
      config?.emitterVerificationLevel,
      "config.emitterVerificationLevel",
    ),
  };
  const tenantId =
    typeof config?.tenantId === "string" && config.tenantId.trim().length > 0
      ? config.tenantId.trim()
      : typeof sharingPolicy?.workspaceId === "string" && sharingPolicy.workspaceId.trim().length > 0
        ? sharingPolicy.workspaceId.trim()
        : undefined;
  if (tenantId) {
    emitter.tenantId = tenantId;
  }
  return emitter;
}

function buildTarget(targetIdentity) {
  const target = {};
  const exposeTargetId =
    typeof targetIdentity?.targetId === "string" &&
    targetIdentity.targetId.trim().length > 0 &&
    (!targetIdentity?.targetRef || targetIdentity?.explicitLink !== false);
  if (exposeTargetId) {
    target.targetId = targetIdentity.targetId.trim();
  }
  if (typeof targetIdentity?.targetRef === "string" && targetIdentity.targetRef.trim().length > 0) {
    target.targetRef = targetIdentity.targetRef.trim();
  }
  if (!target.targetId && !target.targetRef) {
    throw new Error("targetIdentity must include targetId or targetRef");
  }
  if (
    typeof targetIdentity?.verificationState === "string" &&
    targetIdentity.verificationState.trim().length > 0
  ) {
    target.verificationState = targetIdentity.verificationState.trim();
  }
  return target;
}

function buildUnsignedReceipt({
  config,
  decision,
  mapping,
  targetIdentity,
  toolName,
  params,
  result,
  error,
  createdAtMs,
  receiptId,
  sharingPolicy,
  supersedesReceiptId,
}) {
  const normalizedDecision = normalizeDecision(decision);
  const issuedAtMs = Number.isInteger(createdAtMs) && createdAtMs > 0 ? createdAtMs : Date.now();
  const outcomeStatus = deriveOutcomeStatus(normalizedDecision, error);
  const incidentCode = deriveIncidentCode(outcomeStatus, error);
  const observation = extractObservation({ toolName, params, result, error });
  const emitterIdentity = resolveStableEmitterIdentity(config ?? {});

  const unsignedReceipt = {
    receiptId:
      typeof receiptId === "string" && receiptId.trim().length > 0 ? receiptId.trim() : crypto.randomUUID(),
    schemaVersion: RECEIPT_SCHEMA_VERSION_V2,
    issuedAt: new Date(issuedAtMs).toISOString(),
    emitter: buildEmitter(config, sharingPolicy, emitterIdentity),
    target: buildTarget(targetIdentity),
    context: buildContext(mapping),
    outcome: {
      status: outcomeStatus,
      qualityScore: extractQualityScore(result, outcomeStatus),
      policyViolation: outcomeStatus === "policy_denied",
      ...(incidentCode ? { incidentCode } : {}),
    },
    observation,
    sharing: {
      mode: normalizeSharingMode(sharingPolicy?.mode),
      redacted: Array.isArray(sharingPolicy?.redactions) && sharingPolicy.redactions.length > 0,
    },
  };

  if (typeof supersedesReceiptId === "string" && supersedesReceiptId.trim().length > 0) {
    unsignedReceipt.supersedesReceiptId = supersedesReceiptId.trim();
  }
  return unsignedReceipt;
}

function signUnsignedArtifact(unsignedArtifact, config) {
  const signer = buildReceiptSigner(config);
  const canonicalPayload = Buffer.from(canonicalizeJson(unsignedArtifact));
  const signature = crypto.sign(null, canonicalPayload, signer.privateKey);
  return {
    algorithm: signer.algorithm,
    keyId: signer.keyId,
    signature: signature.toString("base64"),
  };
}

function ensureStringEnum(value, fieldName, allowedValues) {
  const normalized = ensureNonEmptyString(value, fieldName);
  if (!allowedValues.has(normalized)) {
    throw new Error(`${fieldName} must be one of: ${Array.from(allowedValues.values()).join(", ")}`);
  }
  return normalized;
}

function validateEmitter(emitter, fieldName) {
  const value = ensureRecord(emitter, fieldName);
  ensureKnownKeys(value, new Set(["emitterId", "emitterType", "verificationLevel", "tenantId"]), fieldName);
  ensureNonEmptyString(value.emitterId, `${fieldName}.emitterId`);
  ensureStringEnum(value.emitterType, `${fieldName}.emitterType`, EMITTER_TYPES);
  ensureStringEnum(value.verificationLevel, `${fieldName}.verificationLevel`, VERIFICATION_LEVELS);
  if (value.tenantId !== undefined && value.tenantId !== null) {
    ensureNonEmptyString(value.tenantId, `${fieldName}.tenantId`);
  }
}

function validateTarget(target, fieldName) {
  const value = ensureRecord(target, fieldName);
  ensureKnownKeys(value, new Set(["targetId", "targetRef", "verificationState"]), fieldName);
  const hasTargetId = value.targetId !== undefined && value.targetId !== null;
  const hasTargetRef = value.targetRef !== undefined && value.targetRef !== null;
  if (!hasTargetId && !hasTargetRef) {
    throw new Error(`${fieldName} must include targetId or targetRef`);
  }
  if (hasTargetId) {
    ensureNonEmptyString(value.targetId, `${fieldName}.targetId`);
  }
  if (hasTargetRef) {
    ensureNonEmptyString(value.targetRef, `${fieldName}.targetRef`);
  }
  if (value.verificationState !== undefined && value.verificationState !== null) {
    ensureNonEmptyString(value.verificationState, `${fieldName}.verificationState`);
  }
}

function validateContext(context, fieldName) {
  const value = ensureRecord(context, fieldName);
  ensureKnownKeys(
    value,
    new Set(["contextTag", "capability", "taskType", "riskTier", "constraints"]),
    fieldName,
  );
  ensureNonEmptyString(value.contextTag, `${fieldName}.contextTag`);
  if (value.capability !== undefined && value.capability !== null) {
    ensureNonEmptyString(value.capability, `${fieldName}.capability`);
  }
  if (value.taskType !== undefined && value.taskType !== null) {
    ensureNonEmptyString(value.taskType, `${fieldName}.taskType`);
  }
  if (value.riskTier !== undefined && value.riskTier !== null) {
    ensureStringEnum(value.riskTier, `${fieldName}.riskTier`, RISK_TIERS);
  }
  if (value.constraints !== undefined && value.constraints !== null) {
    ensureRecord(value.constraints, `${fieldName}.constraints`);
  }
}

function validateOutcome(outcome, fieldName) {
  const value = ensureRecord(outcome, fieldName);
  ensureKnownKeys(value, new Set(["status", "qualityScore", "policyViolation", "incidentCode"]), fieldName);
  ensureNonEmptyString(value.status, `${fieldName}.status`);
  if (value.qualityScore !== undefined && value.qualityScore !== null) {
    if (!Number.isInteger(value.qualityScore) || value.qualityScore < 0 || value.qualityScore > 100) {
      throw new Error(`${fieldName}.qualityScore must be an integer between 0 and 100`);
    }
  }
  if (value.policyViolation !== undefined && typeof value.policyViolation !== "boolean") {
    throw new Error(`${fieldName}.policyViolation must be a boolean when set`);
  }
  if (value.incidentCode !== undefined && value.incidentCode !== null) {
    ensureNonEmptyString(value.incidentCode, `${fieldName}.incidentCode`);
  }
}

function validateObservation(observation, fieldName) {
  const value = ensureRecord(observation, fieldName);
  ensureKnownKeys(
    value,
    new Set(["latencyMs", "retries", "costMicrousd", "requestHash", "responseHash"]),
    fieldName,
  );
  const integerFields = ["latencyMs", "retries", "costMicrousd"];
  for (const key of integerFields) {
    if (value[key] !== undefined && value[key] !== null) {
      if (!Number.isInteger(value[key]) || value[key] < 0) {
        throw new Error(`${fieldName}.${key} must be a non-negative integer when set`);
      }
    }
  }
  if (value.requestHash !== undefined && value.requestHash !== null) {
    ensureNonEmptyString(value.requestHash, `${fieldName}.requestHash`);
  }
  if (value.responseHash !== undefined && value.responseHash !== null) {
    ensureNonEmptyString(value.responseHash, `${fieldName}.responseHash`);
  }
}

function validateSharing(sharing, fieldName) {
  const value = ensureRecord(sharing, fieldName);
  ensureKnownKeys(value, new Set(["mode", "redacted"]), fieldName);
  ensureStringEnum(value.mode, `${fieldName}.mode`, SHARING_MODES);
  if (value.redacted !== undefined && typeof value.redacted !== "boolean") {
    throw new Error(`${fieldName}.redacted must be a boolean when set`);
  }
}

function validateSignature(signature, fieldName) {
  const value = ensureRecord(signature, fieldName);
  ensureKnownKeys(value, new Set(["algorithm", "keyId", "signature"]), fieldName);
  ensureStringEnum(value.algorithm, `${fieldName}.algorithm`, SIGNATURE_ALGORITHMS);
  ensureNonEmptyString(value.keyId, `${fieldName}.keyId`);
  ensureNonEmptyString(value.signature, `${fieldName}.signature`);
}

export function shouldPersistReceiptForMapping() {
  return true;
}

export function validateReceiptV2(receipt) {
  const value = ensureRecord(receipt, "receipt");
  ensureKnownKeys(
    value,
    new Set([
      "receiptId",
      "schemaVersion",
      "issuedAt",
      "emitter",
      "target",
      "context",
      "outcome",
      "observation",
      "sharing",
      "supersedesReceiptId",
      "signature",
    ]),
    "receipt",
  );
  ensureNonEmptyString(value.receiptId, "receipt.receiptId");
  if (value.schemaVersion !== RECEIPT_SCHEMA_VERSION_V2) {
    throw new Error(`receipt.schemaVersion must be ${RECEIPT_SCHEMA_VERSION_V2}`);
  }
  ensureIsoDateTimeString(value.issuedAt, "receipt.issuedAt");
  validateEmitter(value.emitter, "receipt.emitter");
  validateTarget(value.target, "receipt.target");
  validateContext(value.context, "receipt.context");
  validateOutcome(value.outcome, "receipt.outcome");
  if (value.observation !== undefined && value.observation !== null) {
    validateObservation(value.observation, "receipt.observation");
  }
  if (value.sharing !== undefined && value.sharing !== null) {
    validateSharing(value.sharing, "receipt.sharing");
  }
  if (value.supersedesReceiptId !== undefined && value.supersedesReceiptId !== null) {
    ensureNonEmptyString(value.supersedesReceiptId, "receipt.supersedesReceiptId");
  }
  validateSignature(value.signature, "receipt.signature");
  return value;
}

export function buildLocalInteractionReceipt(input) {
  const unsignedReceipt = buildUnsignedReceipt(input ?? {});
  const receipt = {
    ...unsignedReceipt,
    signature: signUnsignedArtifact(unsignedReceipt, input?.config ?? {}),
  };
  validateReceiptV2(receipt);
  return receipt;
}

export function computeReceiptContentHash(receipt) {
  validateReceiptV2(receipt);
  const unsignedReceipt = { ...receipt };
  delete unsignedReceipt.signature;
  return computeCanonicalJsonHash(unsignedReceipt);
}

export function validateReceiptInvalidationV2(invalidation) {
  const value = ensureRecord(invalidation, "invalidation");
  ensureKnownKeys(
    value,
    new Set([
      "invalidationId",
      "schemaVersion",
      "issuedAt",
      "emitter",
      "invalidatesReceiptId",
      "reason",
      "signature",
    ]),
    "invalidation",
  );
  ensureNonEmptyString(value.invalidationId, "invalidation.invalidationId");
  if (value.schemaVersion !== RECEIPT_INVALIDATION_SCHEMA_VERSION_V2) {
    throw new Error(`invalidation.schemaVersion must be ${RECEIPT_INVALIDATION_SCHEMA_VERSION_V2}`);
  }
  ensureIsoDateTimeString(value.issuedAt, "invalidation.issuedAt");
  validateEmitter(value.emitter, "invalidation.emitter");
  ensureNonEmptyString(value.invalidatesReceiptId, "invalidation.invalidatesReceiptId");
  ensureNonEmptyString(value.reason, "invalidation.reason");
  validateSignature(value.signature, "invalidation.signature");
  return value;
}

export function buildReceiptInvalidation(input) {
  const payload = input ?? {};
  const issuedAtMs =
    Number.isInteger(payload.issuedAtMs) && payload.issuedAtMs > 0 ? payload.issuedAtMs : Date.now();
  const emitterIdentity = resolveStableEmitterIdentity(payload.config ?? {});
  const unsignedInvalidation = {
    invalidationId:
      typeof payload.invalidationId === "string" && payload.invalidationId.trim().length > 0
        ? payload.invalidationId.trim()
        : crypto.randomUUID(),
    schemaVersion: RECEIPT_INVALIDATION_SCHEMA_VERSION_V2,
    issuedAt: new Date(issuedAtMs).toISOString(),
    emitter: buildEmitter(payload.config ?? {}, payload.sharingPolicy, emitterIdentity),
    invalidatesReceiptId: ensureNonEmptyString(payload.invalidatesReceiptId, "invalidatesReceiptId"),
    reason: ensureNonEmptyString(payload.reason, "reason"),
  };
  const invalidation = {
    ...unsignedInvalidation,
    signature: signUnsignedArtifact(unsignedInvalidation, payload.config ?? {}),
  };
  validateReceiptInvalidationV2(invalidation);
  return invalidation;
}

export function computeReceiptInvalidationContentHash(invalidation) {
  validateReceiptInvalidationV2(invalidation);
  const unsignedInvalidation = { ...invalidation };
  delete unsignedInvalidation.signature;
  return computeCanonicalJsonHash(unsignedInvalidation);
}

function deriveSignalConfidence(receipt) {
  let confidence = 40;
  if (receipt?.observation?.requestHash && receipt?.observation?.responseHash) {
    confidence += 10;
  }
  if (receipt?.emitter?.verificationLevel === "verified") {
    confidence += 10;
  } else if (receipt?.emitter?.verificationLevel === "attested") {
    confidence += 20;
  }
  if (typeof receipt?.target?.verificationState === "string" && /verified/i.test(receipt.target.verificationState)) {
    confidence += 5;
  }
  return Math.min(confidence, 100);
}

function deriveSignalPolarity(receipt) {
  const outcomeStatus = receipt?.outcome?.status;
  if (outcomeStatus === "success") {
    return 1;
  }
  if (outcomeStatus === "partial" || outcomeStatus === "timeout") {
    return 0;
  }
  return -1;
}

function buildAskActionSnapshot(askResolution) {
  if (!isRecord(askResolution)) {
    return null;
  }
  return {
    action: askResolution.action,
    ttlSeconds: askResolution.ttlSeconds ?? null,
    expiresAtU64: askResolution.expiresAtMs ?? null,
    persistedOverride: askResolution.persistedOverride ?? false,
    userApproved: askResolution.userApproved ?? false,
  };
}

function normalizeSignalKind(value) {
  if (value === undefined || value === null) {
    return "execution_outcome";
  }
  const signalKind = ensureNonEmptyString(value, "signalKind");
  if (!SIGNAL_KINDS.has(signalKind)) {
    throw new Error(`signalKind must be one of: ${Array.from(SIGNAL_KINDS.values()).join(", ")}`);
  }
  return signalKind;
}

export function deriveNormalizedSignalFromReceipt({
  receipt,
  targetKey,
  contentHash,
  decision,
  toolName,
  localDecision,
  askResolution,
  signalKind,
}) {
  validateReceiptV2(receipt);
  const normalizedDecision = normalizeDecision(decision);
  const resolvedTargetKey = ensureNonEmptyString(targetKey, "targetKey");

  return {
    schemaVersion: "gateproof-signal-v2",
    signalId: `${receipt.receiptId}:${normalizeSignalKind(signalKind)}`,
    signalKind: normalizeSignalKind(signalKind),
    sourceReceiptId: receipt.receiptId,
    sourceReceiptContentHash: contentHash ?? computeReceiptContentHash(receipt),
    emitterId: receipt.emitter?.emitterId ?? null,
    targetKey: resolvedTargetKey,
    targetId: receipt.target?.targetId ?? null,
    targetRef: receipt.target?.targetRef ?? null,
    toolName: ensureNonEmptyString(toolName, "toolName"),
    contextTag: ensureNonEmptyString(receipt.context?.contextTag, "receipt.context.contextTag"),
    capability: typeof receipt.context?.capability === "string" ? receipt.context.capability : null,
    taskType: typeof receipt.context?.taskType === "string" ? receipt.context.taskType : null,
    riskTier: typeof receipt.context?.riskTier === "string" ? receipt.context.riskTier : null,
    decision: normalizedDecision,
    outcomeStatus: ensureNonEmptyString(receipt.outcome?.status, "receipt.outcome.status"),
    signalScore:
      Number.isInteger(receipt?.outcome?.qualityScore) && receipt.outcome.qualityScore >= 0
        ? receipt.outcome.qualityScore
        : deriveBaseQualityScore(receipt.outcome?.status),
    confidence: deriveSignalConfidence(receipt),
    polarity: deriveSignalPolarity(receipt),
    observedAt: ensureNonEmptyString(receipt.issuedAt, "receipt.issuedAt"),
    details: {
      userApproved:
        typeof askResolution?.userApproved === "boolean" ? askResolution.userApproved : normalizedDecision === "allow",
      observation: isRecord(receipt.observation) ? { ...receipt.observation } : null,
      receiptConstraints: isRecord(receipt.context?.constraints) ? { ...receipt.context.constraints } : null,
      sharingMode: receipt.sharing?.mode ?? "local_only",
      sharingRedacted: receipt.sharing?.redacted === true,
      emitterVerificationLevel: receipt.emitter?.verificationLevel ?? null,
      targetVerificationState: receipt.target?.verificationState ?? null,
      askAction: buildAskActionSnapshot(askResolution),
      decisionSnapshot: localDecision ?? null,
      whySnapshot: Array.isArray(localDecision?.why) ? localDecision.why : null,
    },
  };
}
