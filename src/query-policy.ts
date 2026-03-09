export const RANKING_OBJECTIVE_SAFEST_CHOICE = "safest_choice";
export const RANKING_OBJECTIVE_BEST_QUALITY_UNDER_BUDGET = "best_quality_under_budget";
export const RANKING_OBJECTIVE_FASTEST_ACCEPTABLE_PROVIDER = "fastest_acceptable_provider";
export const RANKING_OBJECTIVE_LOWEST_COST_ACCEPTABLE_PROVIDER = "lowest_cost_acceptable_provider";

const RANKING_OBJECTIVES = new Set([
  RANKING_OBJECTIVE_SAFEST_CHOICE,
  RANKING_OBJECTIVE_BEST_QUALITY_UNDER_BUDGET,
  RANKING_OBJECTIVE_FASTEST_ACCEPTABLE_PROVIDER,
  RANKING_OBJECTIVE_LOWEST_COST_ACCEPTABLE_PROVIDER,
]);

function isRecord(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function ensureNonEmptyString(value, fieldName) {
  if (typeof value !== "string" || value.trim().length === 0) {
    throw new Error(`${fieldName} must be a non-empty string`);
  }
  return value.trim();
}

function normalizeOptionalPositiveNumber(value, fieldName) {
  if (value === undefined || value === null) {
    return undefined;
  }
  if (typeof value !== "number" || !Number.isFinite(value) || value <= 0) {
    throw new Error(`${fieldName} must be a positive number when set`);
  }
  return value;
}

function normalizeOptionalScope(value, fieldName) {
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

function normalizeObjectiveAlias(value) {
  return ensureNonEmptyString(value, "objective")
    .toLowerCase()
    .replace(/[\s-]+/g, "_");
}

function compareNullableNumber(left, right, order = "asc") {
  const leftNumber = typeof left === "number" && Number.isFinite(left) ? left : null;
  const rightNumber = typeof right === "number" && Number.isFinite(right) ? right : null;
  if (leftNumber === null && rightNumber === null) {
    return 0;
  }
  if (leftNumber === null) {
    return 1;
  }
  if (rightNumber === null) {
    return -1;
  }
  return order === "asc" ? leftNumber - rightNumber : rightNumber - leftNumber;
}

function authorizeDecisionRank(value) {
  if (value === "ALLOW") {
    return 0;
  }
  if (value === "ESCALATE") {
    return 1;
  }
  return 2;
}

function compareSafest(left, right) {
  return (
    right.score - left.score ||
    right.confidence - left.confidence ||
    right.sampleSize - left.sampleSize ||
    right.uniqueEmitters - left.uniqueEmitters ||
    String(left.targetKey).localeCompare(String(right.targetKey))
  );
}

function formatUsd(value) {
  return `$${Number(value).toFixed(2)}`;
}

function scopesMatch(policyScope, requestedScope) {
  if (typeof policyScope === "string" || typeof requestedScope === "string") {
    return policyScope === requestedScope;
  }
  if (Array.isArray(policyScope) || Array.isArray(requestedScope)) {
    return JSON.stringify(policyScope) === JSON.stringify(requestedScope);
  }
  if (!isRecord(policyScope) || !isRecord(requestedScope)) {
    return Object.is(policyScope, requestedScope);
  }
  for (const [key, policyValue] of Object.entries(policyScope)) {
    if (!(key in requestedScope) || !scopesMatch(policyValue, requestedScope[key])) {
      return false;
    }
  }
  return true;
}

export function normalizeRankingObjective(value, fieldName = "objective") {
  if (value === undefined || value === null) {
    return undefined;
  }
  const normalized = normalizeObjectiveAlias(ensureNonEmptyString(value, fieldName));
  if (!RANKING_OBJECTIVES.has(normalized)) {
    throw new Error(
      `${fieldName} must be one of: ${Array.from(RANKING_OBJECTIVES.values()).join(", ")}`,
    );
  }
  return normalized;
}

export function normalizeRequestedAction(value, fieldName = "requestedAction") {
  if (value === undefined || value === null) {
    return undefined;
  }
  if (typeof value === "string") {
    return {
      actionType: ensureNonEmptyString(value, fieldName),
    };
  }

  if (!isRecord(value)) {
    throw new Error(`${fieldName} must be a string or object`);
  }
  const action = value;
  const actionType =
    typeof action.actionType === "string" && action.actionType.trim().length > 0
      ? action.actionType.trim()
      : typeof action.type === "string" && action.type.trim().length > 0
        ? action.type.trim()
        : typeof action.name === "string" && action.name.trim().length > 0
          ? action.name.trim()
          : undefined;
  const scope = normalizeOptionalScope(action.scope, `${fieldName}.scope`);
  const amountUsd = normalizeOptionalPositiveNumber(
    action.amountUsd ?? action.amount ?? action.amount_usd,
    `${fieldName}.amountUsd`,
  );
  if (!actionType && scope === undefined && amountUsd === undefined) {
    throw new Error(`${fieldName} must include actionType, scope, or amountUsd`);
  }
  return {
    actionType,
    scope,
    amountUsd,
  };
}

export function evaluateRequestedActionPolicy(policy, requestedAction) {
  const policyCaveats = [];
  let forceDecision = null;

  if (typeof policy?.amountCapUsd === "number" && Number.isFinite(policy.amountCapUsd) && policy.amountCapUsd > 0) {
    if (requestedAction?.amountUsd === undefined) {
      policyCaveats.push(
        `Policy cap ${formatUsd(policy.amountCapUsd)} requires requested action.amountUsd for evaluation.`,
      );
      forceDecision = forceDecision ?? "ESCALATE";
    } else if (requestedAction.amountUsd > policy.amountCapUsd) {
      policyCaveats.push(
        `Requested amount ${formatUsd(requestedAction.amountUsd)} exceeds policy cap ${formatUsd(policy.amountCapUsd)}.`,
      );
      forceDecision = "DENY";
    }
  }

  if (policy?.scope !== undefined) {
    if (requestedAction?.scope === undefined) {
      policyCaveats.push("Policy scope cap requires requested action.scope for evaluation.");
      forceDecision = forceDecision ?? "ESCALATE";
    } else if (!scopesMatch(policy.scope, requestedAction.scope)) {
      policyCaveats.push("Requested scope exceeds the active policy scope cap.");
      forceDecision = "DENY";
    }
  }

  return {
    requestedAction: requestedAction ?? null,
    policyCaveats,
    forceDecision,
  };
}

export function summarizeObservationMetrics(signals) {
  const latencyValues = [];
  const costValues = [];
  const qualityValues = [];
  for (const signal of Array.isArray(signals) ? signals : []) {
    const observation = signal?.signal?.details?.observation;
    if (typeof observation?.latencyMs === "number" && Number.isFinite(observation.latencyMs) && observation.latencyMs >= 0) {
      latencyValues.push(observation.latencyMs);
    }
    if (
      typeof observation?.costMicrousd === "number" &&
      Number.isFinite(observation.costMicrousd) &&
      observation.costMicrousd >= 0
    ) {
      costValues.push(observation.costMicrousd / 1_000_000);
    }
    if (typeof signal?.signalScore === "number" && Number.isFinite(signal.signalScore)) {
      qualityValues.push(signal.signalScore);
    }
  }
  return {
    averageLatencyMs:
      latencyValues.length > 0
        ? Number((latencyValues.reduce((sum, value) => sum + value, 0) / latencyValues.length).toFixed(2))
        : null,
    averageCostUsd:
      costValues.length > 0
        ? Number((costValues.reduce((sum, value) => sum + value, 0) / costValues.length).toFixed(6))
        : null,
    averageQualityScore:
      qualityValues.length > 0
        ? Number((qualityValues.reduce((sum, value) => sum + value, 0) / qualityValues.length).toFixed(2))
        : null,
  };
}

export function buildRankingPolicyCaveats({ objective, metrics, policy }) {
  const caveats = [];
  if (objective === RANKING_OBJECTIVE_FASTEST_ACCEPTABLE_PROVIDER && metrics.averageLatencyMs === null) {
    caveats.push("Latency observations are unavailable for the requested ranking objective.");
  }
  if (objective === RANKING_OBJECTIVE_LOWEST_COST_ACCEPTABLE_PROVIDER && metrics.averageCostUsd === null) {
    caveats.push("Cost observations are unavailable for the requested ranking objective.");
  }
  if (objective === RANKING_OBJECTIVE_BEST_QUALITY_UNDER_BUDGET) {
    if (
      typeof policy?.constraints?.costUsdMax !== "number" ||
      !Number.isFinite(policy.constraints.costUsdMax) ||
      policy.constraints.costUsdMax <= 0
    ) {
      caveats.push("No costUsdMax constraint was provided; ranking falls back to quality-first ordering.");
    }
    if (metrics.averageCostUsd === null) {
      caveats.push("Cost observations are unavailable for budget-aware ranking.");
    }
  }
  return caveats;
}

export function compareRankedCandidates(left, right, objective, policy) {
  if (objective === RANKING_OBJECTIVE_FASTEST_ACCEPTABLE_PROVIDER) {
    return (
      authorizeDecisionRank(left.authorizeDecision) - authorizeDecisionRank(right.authorizeDecision) ||
      compareNullableNumber(left.metrics?.averageLatencyMs, right.metrics?.averageLatencyMs, "asc") ||
      compareSafest(left, right)
    );
  }

  if (objective === RANKING_OBJECTIVE_LOWEST_COST_ACCEPTABLE_PROVIDER) {
    return (
      authorizeDecisionRank(left.authorizeDecision) - authorizeDecisionRank(right.authorizeDecision) ||
      compareNullableNumber(left.metrics?.averageCostUsd, right.metrics?.averageCostUsd, "asc") ||
      compareSafest(left, right)
    );
  }

  if (objective === RANKING_OBJECTIVE_BEST_QUALITY_UNDER_BUDGET) {
    const costCap =
      typeof policy?.constraints?.costUsdMax === "number" && Number.isFinite(policy.constraints.costUsdMax)
        ? policy.constraints.costUsdMax
        : null;
    const leftWithinBudget =
      costCap === null || left.metrics?.averageCostUsd === null ? null : left.metrics.averageCostUsd <= costCap;
    const rightWithinBudget =
      costCap === null || right.metrics?.averageCostUsd === null ? null : right.metrics.averageCostUsd <= costCap;
    if (leftWithinBudget !== rightWithinBudget) {
      if (leftWithinBudget === true) {
        return -1;
      }
      if (rightWithinBudget === true) {
        return 1;
      }
    }
    return (
      compareNullableNumber(left.metrics?.averageQualityScore, right.metrics?.averageQualityScore, "desc") ||
      compareSafest(left, right) ||
      compareNullableNumber(left.metrics?.averageCostUsd, right.metrics?.averageCostUsd, "asc")
    );
  }

  return compareSafest(left, right);
}
