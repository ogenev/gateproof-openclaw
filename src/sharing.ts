import crypto from "node:crypto";

const SHARING_MODES = new Set(["local_only", "aggregate", "receipt"]);
const REDACTION_FIELDS = new Set(["request_body", "response_body", "target_ref", "display_name"]);

function isRecord(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function ensureRecord(value, fieldName) {
  if (!isRecord(value)) {
    throw new Error(`${fieldName} must be an object`);
  }
  return value;
}

function ensureNonEmptyString(value, fieldName) {
  if (typeof value !== "string" || value.trim().length === 0) {
    throw new Error(`${fieldName} must be a non-empty string`);
  }
  return value.trim();
}

function readOptionalString(value, fieldName) {
  if (value === undefined || value === null) {
    return undefined;
  }
  if (typeof value !== "string") {
    throw new Error(`${fieldName} must be a string when set`);
  }
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : undefined;
}

function readOptionalPositiveInteger(value, fieldName, fallback) {
  if (value === undefined || value === null) {
    return fallback;
  }
  if (!Number.isInteger(value) || value <= 0) {
    throw new Error(`${fieldName} must be a positive integer when set`);
  }
  return value;
}

function normalizeStringList(value, fieldName, allowedValues) {
  if (value === undefined || value === null) {
    return [];
  }
  if (!Array.isArray(value)) {
    throw new Error(`${fieldName} must be an array when set`);
  }
  const result = [];
  const seen = new Set();
  for (let index = 0; index < value.length; index += 1) {
    const item = ensureNonEmptyString(value[index], `${fieldName}[${index}]`);
    if (allowedValues && !allowedValues.has(item)) {
      throw new Error(
        `${fieldName}[${index}] must be one of: ${Array.from(allowedValues.values()).join(", ")}`,
      );
    }
    if (seen.has(item)) {
      continue;
    }
    seen.add(item);
    result.push(item);
  }
  return result;
}

export function parseSharingPolicy(pluginConfigRaw) {
  const pluginConfig = ensureRecord(pluginConfigRaw ?? {}, "pluginConfig");
  const rawSharing = pluginConfig.sharing;
  if (rawSharing === undefined || rawSharing === null) {
    return {
      mode: "local_only",
      workspaceId: undefined,
      batchSize: 25,
      contextAllowlist: [],
      contextDenylist: [],
      redactions: ["request_body", "response_body"],
    };
  }

  const sharing = ensureRecord(rawSharing, "pluginConfig.sharing");
  const mode =
    sharing.mode === undefined ? "local_only" : ensureNonEmptyString(sharing.mode, "pluginConfig.sharing.mode");
  if (!SHARING_MODES.has(mode)) {
    throw new Error(
      `pluginConfig.sharing.mode must be one of: ${Array.from(SHARING_MODES.values()).join(", ")}`,
    );
  }

  const contextAllowlist = normalizeStringList(
    sharing.contextAllowlist,
    "pluginConfig.sharing.contextAllowlist",
  );
  const contextDenylist = normalizeStringList(
    sharing.contextDenylist,
    "pluginConfig.sharing.contextDenylist",
  );

  return {
    mode,
    workspaceId: readOptionalString(sharing.workspaceId, "pluginConfig.sharing.workspaceId"),
    batchSize: readOptionalPositiveInteger(
      sharing.batchSize,
      "pluginConfig.sharing.batchSize",
      25,
    ),
    contextAllowlist,
    contextDenylist,
    redactions: normalizeStringList(
      sharing.redactions,
      "pluginConfig.sharing.redactions",
      REDACTION_FIELDS,
    ).length
      ? normalizeStringList(
          sharing.redactions,
          "pluginConfig.sharing.redactions",
          REDACTION_FIELDS,
        )
      : ["request_body", "response_body"],
  };
}

export function shouldShareContext(policy, contextTag) {
  return describeSharingEligibility(policy, contextTag).shareable;
}

function percentile(values, quantile) {
  if (!Array.isArray(values) || values.length === 0) {
    return null;
  }
  const sorted = [...values].sort((left, right) => left - right);
  const index = Math.min(
    sorted.length - 1,
    Math.max(0, Math.ceil(sorted.length * quantile) - 1),
  );
  return sorted[index];
}

function redactTargetRef(target) {
  if (!target || typeof target !== "object" || typeof target.targetRef !== "string" || target.targetRef.length === 0) {
    return;
  }
  if (typeof target.targetId === "string" && target.targetId.length > 0) {
    delete target.targetRef;
    return;
  }
  target.targetRef = `sha256:${crypto.createHash("sha256").update(target.targetRef).digest("hex")}`;
}

export function buildUnavailableUploadPreview(policy, payloadKind, reason) {
  const redactions = Array.isArray(policy?.redactions) ? [...policy.redactions] : [];
  return {
    mode: policy?.mode ?? "local_only",
    payloadKind,
    redactions,
    redacted: false,
    shareable: false,
    warnings: [reason],
    payload: null,
  };
}

export function describeSharingEligibility(policy, contextTag) {
  if (!policy || policy.mode === "local_only") {
    return {
      shareable: false,
      reason: "sharing mode is local_only, so nothing will be uploaded.",
    };
  }

  const normalizedContextTag = ensureNonEmptyString(contextTag, "contextTag");
  if (policy.contextDenylist.includes(normalizedContextTag)) {
    return {
      shareable: false,
      reason: `context ${normalizedContextTag} is denied by sharing policy and will not be uploaded.`,
    };
  }
  if (policy.contextAllowlist.length > 0 && !policy.contextAllowlist.includes(normalizedContextTag)) {
    return {
      shareable: false,
      reason: `context ${normalizedContextTag} is not in sharing.contextAllowlist and will not be uploaded.`,
    };
  }
  return {
    shareable: true,
    reason: null,
  };
}

export function buildSharedReceiptPreview(receipt, policy) {
  const preview = structuredClone(receipt);
  const redactions = policy?.redactions ?? [];
  const expectedRedacted = redactions.length > 0;
  if (!isRecord(preview?.sharing)) {
    return buildUnavailableUploadPreview(
      policy,
      "receipt",
      "receipt-sharing requires signed receipts that already include a sharing object.",
    );
  }
  if (preview.sharing.mode !== "receipt") {
    return buildUnavailableUploadPreview(
      policy,
      "receipt",
      `receipt was signed with sharing.mode=${String(preview.sharing.mode)} and cannot be rewritten for receipt upload.`,
    );
  }
  if (preview.sharing.redacted !== expectedRedacted) {
    return buildUnavailableUploadPreview(
      policy,
      "receipt",
      "receipt was signed with different sharing.redacted metadata and cannot be rewritten for receipt upload.",
    );
  }
  if (redactions.includes("target_ref") && preview?.target && typeof preview.target === "object") {
    if (typeof preview.target.targetRef === "string" && preview.target.targetRef.length > 0) {
      return buildUnavailableUploadPreview(
        policy,
        "receipt",
        "target_ref redaction is incompatible with signed receipt sharing; use aggregate mode or share an explicitly identified target.",
      );
    }
  }
  return {
    mode: policy?.mode ?? "local_only",
    payloadKind: "receipt",
    redactions,
    redacted: preview.sharing.redacted === true,
    shareable: true,
    warnings: [],
    payload: preview,
  };
}

export function buildSharedInvalidationPreview(invalidation, policy) {
  return {
    mode: policy?.mode ?? "local_only",
    payloadKind: "invalidation",
    redactions: [],
    redacted: false,
    shareable: true,
    warnings: [],
    payload: structuredClone(invalidation),
  };
}

export function buildAggregatePayload({ receipt, signal, trustStore, sharingPolicy }) {
  const signals = trustStore.listNormalizedSignals({
    targetKey: signal.targetKey,
    contextTag: signal.contextTag,
    limit: 200,
  });
  const executionSignals = signals.filter((item) => item.signalKind === "execution_outcome");
  const sampleSize = executionSignals.length;
  const successCount = executionSignals.filter((item) => item.outcomeStatus === "success").length;
  const qualityScores = executionSignals
    .map((item) => item.signalScore)
    .filter((value) => Number.isInteger(value));
  const latencies = executionSignals
    .map((item) => item.signal?.details?.observation?.latencyMs)
    .filter((value) => typeof value === "number" && Number.isFinite(value) && value >= 0);
  const costs = executionSignals
    .map((item) => item.signal?.details?.observation?.costMicrousd)
    .filter((value) => typeof value === "number" && Number.isFinite(value) && value >= 0);

  const target = {
    targetKey: signal.targetKey,
    targetId: signal.targetId ?? null,
  };
  if (typeof signal.targetRef === "string" && signal.targetRef.length > 0) {
    target.targetRef = signal.targetRef;
    if (sharingPolicy.redactions.includes("target_ref")) {
      redactTargetRef(target);
    }
  } else {
    target.targetRef = null;
  }

  return {
    schemaVersion: "gateproof-aggregate-v2",
    emittedAt: new Date().toISOString(),
    workspaceId: sharingPolicy.workspaceId ?? null,
    target,
    context: {
      contextTag: signal.contextTag,
      capability: signal.capability ?? null,
      taskType: signal.taskType ?? null,
      riskTier: signal.riskTier ?? null,
    },
    emitter: {
      emitterId: signal.emitterId ?? receipt.emitter?.emitterId ?? null,
      verificationLevel: receipt.emitter?.verificationLevel ?? null,
    },
    stats: {
      sampleSize,
      uniqueEmitters: new Set(
        executionSignals.map((item) => item.emitterId ?? item.signalId).filter(Boolean),
      ).size,
      successRate: sampleSize > 0 ? Number((successCount / sampleSize).toFixed(4)) : 0,
      averageQuality:
        qualityScores.length > 0
          ? Number((qualityScores.reduce((sum, value) => sum + value, 0) / qualityScores.length).toFixed(2))
          : null,
      p95LatencyMs: percentile(latencies, 0.95),
      averageCostUsd:
        costs.length > 0
          ? Number((((costs.reduce((sum, value) => sum + value, 0) / costs.length) / 1_000_000)).toFixed(6))
          : null,
    },
    sharing: {
      mode: "aggregate",
      redacted: sharingPolicy.redactions.length > 0,
    },
  };
}

export function buildQueuedUploads({ sharingPolicy, receipt, signal, trustStore }) {
  if (!shouldShareContext(sharingPolicy, signal.contextTag)) {
    return [];
  }

  if (sharingPolicy.mode === "receipt") {
    const preview = buildSharedReceiptPreview(receipt, sharingPolicy);
    if (!preview.shareable || preview.payload === null) {
      return [];
    }
    return [
      {
        payloadKind: "receipt",
        endpointPath: "/v2/receipts",
        targetKey: signal.targetKey,
        contextTag: signal.contextTag,
        workspaceId: sharingPolicy.workspaceId ?? null,
        payload: {
          workspaceId: sharingPolicy.workspaceId ?? null,
          receipts: [preview.payload],
        },
      },
    ];
  }

  return [
    {
      payloadKind: "aggregate",
      endpointPath: "/v2/aggregates",
      targetKey: signal.targetKey,
      contextTag: signal.contextTag,
      workspaceId: sharingPolicy.workspaceId ?? null,
      payload: {
        workspaceId: sharingPolicy.workspaceId ?? null,
        aggregates: [buildAggregatePayload({ receipt, signal, trustStore, sharingPolicy })],
      },
    },
  ];
}

export function buildQueuedInvalidationUpload({ sharingPolicy, invalidation, storedReceipt }) {
  if (sharingPolicy?.mode !== "receipt") {
    return [];
  }
  const contextTag =
    typeof storedReceipt?.contextTag === "string" && storedReceipt.contextTag.trim().length > 0
      ? storedReceipt.contextTag.trim()
      : undefined;
  if (!contextTag || !shouldShareContext(sharingPolicy, contextTag)) {
    return [];
  }
  return [
    {
      payloadKind: "invalidation",
      endpointPath: "/v2/receipt-invalidations",
      targetKey: storedReceipt?.targetKey ?? null,
      contextTag,
      workspaceId: sharingPolicy.workspaceId ?? null,
      payload: {
        workspaceId: sharingPolicy.workspaceId ?? null,
        invalidations: [buildSharedInvalidationPreview(invalidation, sharingPolicy).payload],
      },
    },
  ];
}
