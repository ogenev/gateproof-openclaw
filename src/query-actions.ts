import { normalizeRankingObjective, normalizeRequestedAction } from "./query-policy.js";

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

function readOptionalPositiveInteger(value, fieldName) {
  if (value === undefined || value === null) {
    return undefined;
  }
  if (!Number.isInteger(value) || value <= 0) {
    throw new Error(`${fieldName} must be a positive integer when set`);
  }
  return value;
}

function readOptionalBoundedInteger(value, fieldName, min, max) {
  if (value === undefined || value === null) {
    return undefined;
  }
  if (!Number.isInteger(value) || value < min || value > max) {
    throw new Error(`${fieldName} must be an integer between ${min} and ${max}`);
  }
  return value;
}

function readOptionalPositiveNumber(value, fieldName) {
  if (value === undefined || value === null) {
    return undefined;
  }
  if (typeof value !== "number" || !Number.isFinite(value) || value <= 0) {
    throw new Error(`${fieldName} must be a positive number when set`);
  }
  return value;
}

function readOptionalScope(value, fieldName) {
  if (value === undefined || value === null) {
    return undefined;
  }
  if (typeof value === "string") {
    return ensureNonEmptyString(value, fieldName);
  }
  if (isRecord(value)) {
    return value;
  }
  throw new Error(`${fieldName} must be a string or object when set`);
}

function readTargetIdentity(action, fieldName) {
  const payload = ensureRecord(action, fieldName);
  return {
    targetId:
      typeof payload.targetId === "string" && payload.targetId.trim().length > 0
        ? payload.targetId.trim()
        : typeof payload.targetPrincipalId === "string" && payload.targetPrincipalId.trim().length > 0
          ? payload.targetPrincipalId.trim()
          : undefined,
    targetRef:
      typeof payload.targetRef === "string" && payload.targetRef.trim().length > 0
        ? payload.targetRef.trim()
        : undefined,
    displayName:
      typeof payload.displayName === "string" && payload.displayName.trim().length > 0
        ? payload.displayName.trim()
        : undefined,
  };
}

function buildPolicy(action, fallbackMapping, fieldName) {
  const payload = ensureRecord(action, fieldName);
  const fallbackPolicy = isRecord(fallbackMapping?.policy) ? fallbackMapping.policy : {};
  const nestedPolicy = isRecord(payload.policy) ? payload.policy : {};
  const readPolicyValue = (key) => {
    if (nestedPolicy[key] !== undefined) {
      return nestedPolicy[key];
    }
    if (payload[key] !== undefined) {
      return payload[key];
    }
    return fallbackPolicy[key];
  };

  const view =
    typeof readPolicyValue("view") === "string" && readPolicyValue("view").trim().length > 0
      ? readPolicyValue("view").trim()
      : typeof fallbackPolicy.view === "string" && fallbackPolicy.view.trim().length > 0
        ? fallbackPolicy.view.trim()
        : "local";
  const fallbackBehavior =
    typeof readPolicyValue("fallbackBehavior") === "string" &&
    readPolicyValue("fallbackBehavior").trim().length > 0
      ? readPolicyValue("fallbackBehavior").trim()
      : view === "local"
        ? "allow_local_fallback"
        : "require_exact_view";
  const grantTtlSeconds =
    readOptionalPositiveInteger(
      readPolicyValue("grantTtlSeconds") ?? readPolicyValue("ttlSeconds"),
      `${fieldName}.policy.grantTtlSeconds`,
    ) ?? undefined;
  const requiredEvidenceFreshnessMs =
    readOptionalPositiveInteger(
      readPolicyValue("requiredEvidenceFreshnessMs"),
      `${fieldName}.policy.requiredEvidenceFreshnessMs`,
    ) ?? undefined;
  const maxSignalAgeMs =
    readOptionalPositiveInteger(
      readPolicyValue("maxSignalAgeMs"),
      `${fieldName}.policy.maxSignalAgeMs`,
    ) ?? requiredEvidenceFreshnessMs;

  return {
    view,
    fallbackBehavior,
    objective: normalizeRankingObjective(readPolicyValue("objective"), `${fieldName}.policy.objective`),
    allowScore: readOptionalBoundedInteger(readPolicyValue("allowScore"), `${fieldName}.policy.allowScore`, 0, 100),
    allowConfidence: readOptionalBoundedInteger(
      readPolicyValue("allowConfidence"),
      `${fieldName}.policy.allowConfidence`,
      0,
      100,
    ),
    askScore: readOptionalBoundedInteger(readPolicyValue("askScore"), `${fieldName}.policy.askScore`, 0, 100),
    askConfidence: readOptionalBoundedInteger(
      readPolicyValue("askConfidence"),
      `${fieldName}.policy.askConfidence`,
      0,
      100,
    ),
    minSampleSizeToAllow: readOptionalPositiveInteger(
      readPolicyValue("minSampleSizeToAllow"),
      `${fieldName}.policy.minSampleSizeToAllow`,
    ),
    maxSignalAgeMs,
    requiredEvidenceFreshnessMs,
    grantTtlSeconds,
    scope: readOptionalScope(readPolicyValue("scope"), `${fieldName}.policy.scope`),
    amountCapUsd: readOptionalPositiveNumber(readPolicyValue("amountCapUsd"), `${fieldName}.policy.amountCapUsd`),
  };
}

function buildMapping(action, fallbackMapping, fieldName) {
  const payload = ensureRecord(action, fieldName);
  const contextTag =
    typeof payload.contextTag === "string" && payload.contextTag.trim().length > 0
      ? payload.contextTag.trim()
      : fallbackMapping?.contextTag;
  if (!contextTag) {
    throw new Error(`${fieldName}.contextTag is required when no mapped tool context is available`);
  }
  return {
    contextTag,
    capability:
      typeof payload.capability === "string" && payload.capability.trim().length > 0
        ? payload.capability.trim()
        : fallbackMapping?.capability,
    taskType:
      typeof payload.taskType === "string" && payload.taskType.trim().length > 0
        ? payload.taskType.trim()
        : fallbackMapping?.taskType,
    riskTier:
      typeof payload.riskTier === "string" && payload.riskTier.trim().length > 0
        ? payload.riskTier.trim()
        : fallbackMapping?.riskTier ?? "high",
    constraints:
      isRecord(payload.constraints) && Object.keys(payload.constraints).length > 0
        ? payload.constraints
        : fallbackMapping?.constraints,
    policy: buildPolicy(payload, fallbackMapping, fieldName),
  };
}

export function readAuthorizeActionInput(event, ctx) {
  if (event && typeof event === "object" && event.gateproofAuthorizeAction) {
    return event.gateproofAuthorizeAction;
  }
  if (ctx && typeof ctx === "object" && ctx.gateproofAuthorizeAction) {
    return ctx.gateproofAuthorizeAction;
  }
  return undefined;
}

export function readRankActionInput(event, ctx) {
  if (event && typeof event === "object" && event.gateproofRankAction) {
    return event.gateproofRankAction;
  }
  if (ctx && typeof ctx === "object" && ctx.gateproofRankAction) {
    return ctx.gateproofRankAction;
  }
  return undefined;
}

export function readWhyActionInput(event, ctx) {
  if (event && typeof event === "object" && event.gateproofWhyAction) {
    return event.gateproofWhyAction;
  }
  if (ctx && typeof ctx === "object" && ctx.gateproofWhyAction) {
    return ctx.gateproofWhyAction;
  }
  return undefined;
}

export function normalizeAuthorizeAction(actionRaw, fallbackMapping) {
  const action = ensureRecord(actionRaw, "gateproofAuthorizeAction");
  const requestedAction =
    action.action !== undefined || action.requestedAction !== undefined
      ? normalizeRequestedAction(
          action.action !== undefined ? action.action : action.requestedAction,
          "gateproofAuthorizeAction.action",
        )
      : action.actionType !== undefined ||
          action.scopeRequest !== undefined ||
          action.requestedScope !== undefined ||
          action.amountUsd !== undefined ||
          action.requestedAmountUsd !== undefined
        ? normalizeRequestedAction(
            {
              actionType: action.actionType,
              scope: action.scopeRequest ?? action.requestedScope,
              amountUsd: action.amountUsd ?? action.requestedAmountUsd,
            },
            "gateproofAuthorizeAction.requestedAction",
          )
        : undefined;
  return {
    target: readTargetIdentity(action, "gateproofAuthorizeAction"),
    mapping: buildMapping(action, fallbackMapping, "gateproofAuthorizeAction"),
    requestedAction: requestedAction ?? null,
  };
}

export function normalizeWhyAction(actionRaw, fallbackMapping) {
  const action = ensureRecord(actionRaw, "gateproofWhyAction");
  return {
    target: readTargetIdentity(action, "gateproofWhyAction"),
    mapping: buildMapping(action, fallbackMapping, "gateproofWhyAction"),
  };
}

export function normalizeRankAction(actionRaw, fallbackMapping) {
  const action = ensureRecord(actionRaw, "gateproofRankAction");
  const targets = Array.isArray(action.targets) ? action.targets : [];
  if (targets.length === 0) {
    throw new Error("gateproofRankAction.targets must be a non-empty array");
  }
  return {
    targets: targets.map((target, index) => readTargetIdentity(target, `gateproofRankAction.targets[${index}]`)),
    mapping: buildMapping(action, fallbackMapping, "gateproofRankAction"),
    limit:
      action.limit === undefined || action.limit === null
        ? targets.length
        : Number.isInteger(action.limit) && action.limit > 0
          ? action.limit
          : (() => {
              throw new Error("gateproofRankAction.limit must be a positive integer when set");
            })(),
  };
}

export function resolveToolMappingForEvent(toolMapEntries, event) {
  if (!event || typeof event.toolName !== "string" || event.toolName.trim().length === 0) {
    return undefined;
  }
  for (const entry of toolMapEntries) {
    if (entry.regex.test(event.toolName)) {
      return entry;
    }
  }
  return undefined;
}

export function buildQueryCacheId(prefix, targetKey, contextTag) {
  return `${ensureNonEmptyString(prefix, "prefix")}:${ensureNonEmptyString(targetKey, "targetKey")}:${ensureNonEmptyString(contextTag, "contextTag")}`;
}
