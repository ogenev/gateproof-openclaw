import {
  RANKING_OBJECTIVE_SAFEST_CHOICE,
  buildRankingPolicyCaveats,
  compareRankedCandidates,
  evaluateRequestedActionPolicy,
  normalizeRankingObjective,
  normalizeRequestedAction,
  summarizeObservationMetrics,
} from "./query-policy.js";

export const DEFAULT_SIGNAL_POLICY_BY_RISK = Object.freeze({
  low: Object.freeze({
    allowScore: 65,
    allowConfidence: 35,
    askScore: 30,
    askConfidence: 10,
    minSampleSizeToAllow: 1,
    maxSignalAgeMs: 30 * 24 * 60 * 60 * 1000,
  }),
  medium: Object.freeze({
    allowScore: 75,
    allowConfidence: 45,
    askScore: 40,
    askConfidence: 15,
    minSampleSizeToAllow: 1,
    maxSignalAgeMs: 30 * 24 * 60 * 60 * 1000,
  }),
  high: Object.freeze({
    allowScore: 85,
    allowConfidence: 55,
    askScore: 45,
    askConfidence: 20,
    minSampleSizeToAllow: 2,
    maxSignalAgeMs: 30 * 24 * 60 * 60 * 1000,
  }),
  critical: Object.freeze({
    allowScore: 90,
    allowConfidence: 65,
    askScore: 50,
    askConfidence: 25,
    minSampleSizeToAllow: 2,
    maxSignalAgeMs: 14 * 24 * 60 * 60 * 1000,
  }),
});

const VALID_SIGNAL_DECISIONS = new Set(["allow", "ask", "deny"]);
const VALID_SIGNAL_KINDS = new Set(["execution_outcome", "policy_override"]);
const VALID_AUTHORIZE_DECISIONS = new Set(["ALLOW", "DENY", "ESCALATE"]);

function ensureRecord(value, fieldName) {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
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

function normalizeBoundedInteger(value, fieldName, min, max) {
  if (!Number.isInteger(value) || value < min || value > max) {
    throw new Error(`${fieldName} must be an integer between ${min} and ${max}`);
  }
  return value;
}

function normalizeOptionalPositiveInteger(value, fieldName) {
  if (value === undefined || value === null) {
    return undefined;
  }
  if (!Number.isInteger(value) || value <= 0) {
    throw new Error(`${fieldName} must be a positive integer when set`);
  }
  return value;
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
  if (typeof value === "object" && !Array.isArray(value)) {
    return { ...value };
  }
  throw new Error(`${fieldName} must be a string or object when set`);
}

function normalizeTimestamp(value, fieldName) {
  if (typeof value === "number" && Number.isFinite(value) && value >= 0) {
    return Math.trunc(value);
  }
  if (typeof value === "string" && value.trim().length > 0) {
    const parsed = Date.parse(value);
    if (Number.isFinite(parsed) && parsed >= 0) {
      return parsed;
    }
  }
  throw new Error(`${fieldName} must be a millisecond timestamp or ISO timestamp`);
}

function clamp(value, min, max) {
  return Math.max(min, Math.min(max, value));
}

function normalizeSignalPolicy(input) {
  const riskTierRaw =
    typeof input?.riskTier === "string" && input.riskTier.trim().length > 0
      ? input.riskTier.trim().toLowerCase()
      : "high";
  const fallback = DEFAULT_SIGNAL_POLICY_BY_RISK[riskTierRaw] ?? DEFAULT_SIGNAL_POLICY_BY_RISK.high;
  const payload = ensureRecord(input ?? fallback, "policy");
  const requiredEvidenceFreshnessMs =
    normalizeOptionalPositiveInteger(payload.requiredEvidenceFreshnessMs, "policy.requiredEvidenceFreshnessMs") ??
    undefined;
  const maxSignalAgeMs =
    normalizeOptionalPositiveInteger(payload.maxSignalAgeMs, "policy.maxSignalAgeMs") ??
    requiredEvidenceFreshnessMs ??
    fallback.maxSignalAgeMs;
  return {
    riskTier: riskTierRaw,
    allowScore: normalizeBoundedInteger(payload.allowScore ?? fallback.allowScore, "policy.allowScore", 0, 100),
    allowConfidence: normalizeBoundedInteger(
      payload.allowConfidence ?? fallback.allowConfidence,
      "policy.allowConfidence",
      0,
      100,
    ),
    askScore: normalizeBoundedInteger(payload.askScore ?? fallback.askScore, "policy.askScore", 0, 100),
    askConfidence: normalizeBoundedInteger(
      payload.askConfidence ?? fallback.askConfidence,
      "policy.askConfidence",
      0,
      100,
    ),
    minSampleSizeToAllow: normalizeBoundedInteger(
      payload.minSampleSizeToAllow ?? fallback.minSampleSizeToAllow,
      "policy.minSampleSizeToAllow",
      1,
      Number.MAX_SAFE_INTEGER,
    ),
    maxSignalAgeMs,
    constraints:
      payload.constraints && typeof payload.constraints === "object" && !Array.isArray(payload.constraints)
        ? { ...payload.constraints }
        : {},
    view:
      typeof payload.view === "string" && payload.view.trim().length > 0 ? payload.view.trim() : "local",
    fallbackBehavior:
      typeof payload.fallbackBehavior === "string" && payload.fallbackBehavior.trim().length > 0
        ? payload.fallbackBehavior.trim()
        : undefined,
    objective:
      normalizeRankingObjective(payload.objective, "policy.objective") ?? RANKING_OBJECTIVE_SAFEST_CHOICE,
    requiredEvidenceFreshnessMs,
    grantTtlSeconds: normalizeOptionalPositiveInteger(payload.grantTtlSeconds, "policy.grantTtlSeconds"),
    scope: normalizeOptionalScope(payload.scope, "policy.scope"),
    amountCapUsd: normalizeOptionalPositiveNumber(payload.amountCapUsd, "policy.amountCapUsd"),
  };
}

function normalizeSignal(input, index) {
  const signal = ensureRecord(input, `signals[${index}]`);
  const decision = ensureNonEmptyString(signal.decision, `signals[${index}].decision`).toLowerCase();
  if (!VALID_SIGNAL_DECISIONS.has(decision)) {
    throw new Error(`signals[${index}].decision must be one of: allow, ask, deny`);
  }
  const signalKind = ensureNonEmptyString(
    signal.signalKind ?? "execution_outcome",
    `signals[${index}].signalKind`,
  );
  if (!VALID_SIGNAL_KINDS.has(signalKind)) {
    throw new Error(
      `signals[${index}].signalKind must be one of: ${Array.from(VALID_SIGNAL_KINDS.values()).join(", ")}`,
    );
  }
  return {
    signalId:
      typeof signal.signalId === "string" && signal.signalId.trim().length > 0
        ? signal.signalId.trim()
        : `signal-${index}`,
    signalKind,
    emitterId:
      typeof signal.emitterId === "string" && signal.emitterId.trim().length > 0
        ? signal.emitterId.trim()
        : null,
    decision,
    outcomeStatus:
      typeof signal.outcomeStatus === "string" && signal.outcomeStatus.trim().length > 0
        ? signal.outcomeStatus.trim()
        : "unknown",
    signalScore: normalizeBoundedInteger(signal.signalScore, `signals[${index}].signalScore`, 0, 100),
    confidence: normalizeBoundedInteger(signal.confidence, `signals[${index}].confidence`, 0, 100),
    polarity: normalizeBoundedInteger(signal.polarity, `signals[${index}].polarity`, -1, 1),
    observedAtMs: normalizeTimestamp(signal.observedAt, `signals[${index}].observedAt`),
    signal: signal.signal && typeof signal.signal === "object" ? signal.signal : null,
  };
}

function computeRecencyWeight(ageMs) {
  if (ageMs <= 7 * 24 * 60 * 60 * 1000) {
    return 1;
  }
  if (ageMs <= 30 * 24 * 60 * 60 * 1000) {
    return 0.85;
  }
  if (ageMs <= 90 * 24 * 60 * 60 * 1000) {
    return 0.55;
  }
  return 0.25;
}

function detectSignalExpiration(signal) {
  const expiresAtU64 = signal?.signal?.details?.askAction?.expiresAtU64;
  if (expiresAtU64 === undefined || expiresAtU64 === null) {
    return null;
  }
  return normalizeTimestamp(expiresAtU64, "signal.details.askAction.expiresAtU64");
}

function pickActiveOverrideSignal(signals, nowMs) {
  for (const signal of signals) {
    if (signal.signalKind !== "policy_override") {
      continue;
    }
    const expiresAtMs = detectSignalExpiration(signal);
    if (expiresAtMs !== null && expiresAtMs <= nowMs) {
      continue;
    }
    return {
      decision: signal.decision,
      source: signal.signal?.details?.askAction?.action ?? signal.signalKind,
      signalId: signal.signalId,
      observedAt: signal.observedAtMs,
      expiresAt: expiresAtMs,
    };
  }
  return null;
}

function mapAuthorizeDecision(decision) {
  if (!VALID_AUTHORIZE_DECISIONS.has(decision)) {
    throw new Error(
      `authorize decision must be one of: ${Array.from(VALID_AUTHORIZE_DECISIONS.values()).join(", ")}`,
    );
  }
  if (decision === "ALLOW") {
    return "allow";
  }
  if (decision === "ESCALATE") {
    return "ask";
  }
  return "deny";
}

function buildEvidenceEntry(signal, effectiveSignalScore) {
  return {
    signalId: signal.signalId,
    emitterId: signal.emitterId,
    signalKind: signal.signalKind,
    decision: signal.decision,
    outcomeStatus: signal.outcomeStatus,
    signalScore: signal.signalScore,
    effectiveSignalScore,
    confidence: signal.confidence,
    observedAt: new Date(signal.observedAtMs).toISOString(),
  };
}

function readObservation(signal) {
  const observation = signal?.signal?.details?.observation;
  return observation && typeof observation === "object" ? observation : null;
}

function normalizeConstraintBudget(constraints) {
  const budget = constraints && typeof constraints === "object" ? constraints : {};
  const normalized = {};
  if (Number.isInteger(budget.latencyMsMax) && budget.latencyMsMax > 0) {
    normalized.latencyMsMax = budget.latencyMsMax;
  }
  if (typeof budget.costUsdMax === "number" && Number.isFinite(budget.costUsdMax) && budget.costUsdMax > 0) {
    normalized.costUsdMax = budget.costUsdMax;
  }
  if (Number.isInteger(budget.retriesMax) && budget.retriesMax >= 0) {
    normalized.retriesMax = budget.retriesMax;
  }
  return normalized;
}

function evaluateConstraintFit(signal, policyConstraints) {
  const observation = readObservation(signal);
  const constraints = normalizeConstraintBudget(policyConstraints);
  const fit = {
    effectiveSignalScore: signal.signalScore,
    latencyViolation: false,
    costViolation: false,
    retriesViolation: false,
  };
  if (!observation || Object.keys(constraints).length === 0) {
    return fit;
  }

  let scoreAdjustment = 0;
  if (constraints.latencyMsMax !== undefined && typeof observation.latencyMs === "number") {
    if (observation.latencyMs <= constraints.latencyMsMax) {
      scoreAdjustment += 2;
    } else {
      fit.latencyViolation = true;
      const overrunRatio = observation.latencyMs / constraints.latencyMsMax - 1;
      scoreAdjustment -= Math.min(20, 6 + Math.round(overrunRatio * 14));
    }
  }
  if (constraints.costUsdMax !== undefined && typeof observation.costMicrousd === "number") {
    const costUsd = observation.costMicrousd / 1_000_000;
    if (costUsd <= constraints.costUsdMax) {
      scoreAdjustment += 2;
    } else {
      fit.costViolation = true;
      const overrunRatio = costUsd / constraints.costUsdMax - 1;
      scoreAdjustment -= Math.min(16, 5 + Math.round(overrunRatio * 10));
    }
  }
  if (constraints.retriesMax !== undefined && typeof observation.retries === "number") {
    if (observation.retries <= constraints.retriesMax) {
      scoreAdjustment += 1;
    } else {
      fit.retriesViolation = true;
      scoreAdjustment -= Math.min(12, (observation.retries - constraints.retriesMax) * 4);
    }
  }
  fit.effectiveSignalScore = clamp(Math.round(signal.signalScore + scoreAdjustment), 0, 100);
  return fit;
}

function emitterWeight(signal) {
  const verificationLevel = signal?.signal?.details?.emitterVerificationLevel;
  if (verificationLevel === "attested") {
    return 1.1;
  }
  if (verificationLevel === "verified") {
    return 1.05;
  }
  return 1;
}

function buildWhyLines(summary) {
  const why = [
    `${summary.sampleSize} receipt-derived signal(s) from ${summary.uniqueEmitters} emitter(s) were used in the local view.`,
    `Direct evidence scored ${summary.score}/100 with confidence ${summary.confidence}/100.`,
  ];
  if (summary.activeOverride) {
    why.push(
      `A local override (${summary.activeOverride.source ?? summary.activeOverride.decision}) forced ${summary.authorizeDecision}.`,
    );
    return why;
  }
  why.push(
    `Evidence mix: ${summary.positiveCount} positive, ${summary.negativeCount} negative, ${summary.neutralCount} neutral.`,
  );
  if (summary.ignoredSignalCount > 0) {
    why.push(`${summary.ignoredSignalCount} signal(s) were excluded by the active trust circle.`);
  }
  if (summary.stale) {
    why.push("Newest evidence is stale for the active policy window.");
  }
  if (summary.conflicts) {
    why.push("Evidence is conflicting, so the result was escalated instead of auto-allowing.");
  }
  if (summary.latencyViolations > 0) {
    why.push(`${summary.latencyViolations} signal(s) exceeded the active latency budget.`);
  }
  if (summary.costViolations > 0) {
    why.push(`${summary.costViolations} signal(s) exceeded the active cost budget.`);
  }
  if (summary.retriesViolations > 0) {
    why.push(`${summary.retriesViolations} signal(s) exceeded the active retries budget.`);
  }
  return why;
}

function applyRequestedActionPolicyGate(result, requestedAction) {
  const gate = evaluateRequestedActionPolicy(result?.policy ?? {}, requestedAction);
  let authorizeDecision = result.authorizeDecision;
  if (gate.forceDecision === "DENY") {
    authorizeDecision = "DENY";
  } else if (gate.forceDecision === "ESCALATE" && authorizeDecision === "ALLOW") {
    authorizeDecision = "ESCALATE";
  }
  return {
    ...result,
    authorizeDecision,
    decision: mapAuthorizeDecision(authorizeDecision),
    requestedAction: gate.requestedAction,
    policyCaveats: gate.policyCaveats,
    why:
      gate.policyCaveats.length > 0
        ? [...gate.policyCaveats, ...(Array.isArray(result?.why) ? result.why : [])]
        : result.why,
  };
}

export function evaluateLocalSignals(input) {
  const payload = ensureRecord(input, "evaluate input");
  const policy = normalizeSignalPolicy(payload.policy);
  const requestedAction = normalizeRequestedAction(payload.requestedAction, "requestedAction");
  const nowMs =
    payload.nowMs === undefined ? Date.now() : normalizeTimestamp(payload.nowMs, "nowMs");
  const ignoredSignalCount = normalizeBoundedInteger(
    payload.ignoredSignalCount ?? 0,
    "ignoredSignalCount",
    0,
    Number.MAX_SAFE_INTEGER,
  );
  const normalizedSignals = Array.isArray(payload.signals)
    ? payload.signals.map((signal, index) => normalizeSignal(signal, index))
    : [];
  const activeOverride = pickActiveOverrideSignal(normalizedSignals, nowMs);

  if (activeOverride?.decision === "deny") {
    const result = {
      view: "local",
      authorizeDecision: "DENY",
      decision: "deny",
      score: 0,
      confidence: 100,
      sampleSize: 0,
      uniqueEmitters: 0,
      policy,
      directOverride: {
        decision: activeOverride.decision,
        source: activeOverride.source,
        signalId: activeOverride.signalId,
        observedAt: new Date(activeOverride.observedAt).toISOString(),
        expiresAt: activeOverride.expiresAt === null ? null : new Date(activeOverride.expiresAt).toISOString(),
      },
      evidence: {
        positiveCount: 0,
        negativeCount: 0,
        neutralCount: 0,
        ignoredSignalCount,
        stale: false,
        conflicts: false,
        latestObservedAt: null,
        oldestObservedAt: null,
        topPositive: [],
        topNegative: [],
      },
    };
    result.why = buildWhyLines({
      ...result,
      activeOverride,
      positiveCount: 0,
      negativeCount: 0,
      neutralCount: 0,
      stale: false,
      conflicts: false,
      ignoredSignalCount,
    });
    return applyRequestedActionPolicyGate(result, requestedAction);
  }

  if (activeOverride?.decision === "allow") {
    const result = {
      view: "local",
      authorizeDecision: "ALLOW",
      decision: "allow",
      score: 100,
      confidence: 100,
      sampleSize: 0,
      uniqueEmitters: 0,
      policy,
      directOverride: {
        decision: activeOverride.decision,
        source: activeOverride.source,
        signalId: activeOverride.signalId,
        observedAt: new Date(activeOverride.observedAt).toISOString(),
        expiresAt: activeOverride.expiresAt === null ? null : new Date(activeOverride.expiresAt).toISOString(),
      },
      evidence: {
        positiveCount: 0,
        negativeCount: 0,
        neutralCount: 0,
        ignoredSignalCount,
        stale: false,
        conflicts: false,
        latestObservedAt: null,
        oldestObservedAt: null,
        topPositive: [],
        topNegative: [],
      },
    };
    result.why = buildWhyLines({
      ...result,
      activeOverride,
      positiveCount: 0,
      negativeCount: 0,
      neutralCount: 0,
      stale: false,
      conflicts: false,
      ignoredSignalCount,
    });
    return applyRequestedActionPolicyGate(result, requestedAction);
  }

  const evidenceSignals = normalizedSignals.filter((signal) => signal.signalKind === "execution_outcome");
  if (evidenceSignals.length === 0) {
    const authorizeDecision = activeOverride?.decision === "ask" ? "ESCALATE" : "DENY";
    const result = {
      view: "local",
      authorizeDecision,
      decision: mapAuthorizeDecision(authorizeDecision),
      score: 0,
      confidence: 0,
      sampleSize: 0,
      uniqueEmitters: 0,
      policy,
      directOverride: null,
      evidence: {
        positiveCount: 0,
        negativeCount: 0,
        neutralCount: 0,
        ignoredSignalCount,
        stale: true,
        conflicts: false,
        latestObservedAt: null,
        oldestObservedAt: null,
        topPositive: [],
        topNegative: [],
      },
    };
    result.why = buildWhyLines({
      ...result,
      activeOverride,
      positiveCount: 0,
      negativeCount: 0,
      neutralCount: 0,
      stale: true,
      conflicts: false,
      ignoredSignalCount,
    });
    return applyRequestedActionPolicyGate(result, requestedAction);
  }

  let weightedScoreNumerator = 0;
  let weightedScoreDenominator = 0;
  let weightedConfidenceNumerator = 0;
  let latestObservedAtMs = null;
  let oldestObservedAtMs = null;
  let positiveCount = 0;
  let negativeCount = 0;
  let neutralCount = 0;
  let latencyViolations = 0;
  let costViolations = 0;
  let retriesViolations = 0;
  const scoredSignals = [];

  for (const signal of evidenceSignals) {
    const ageMs = Math.max(nowMs - signal.observedAtMs, 0);
    const recencyWeight = computeRecencyWeight(ageMs);
    const fit = evaluateConstraintFit(signal, policy.constraints);
    const effectiveSignalScore = fit.effectiveSignalScore;
    const weight = recencyWeight * emitterWeight(signal);
    weightedScoreNumerator += effectiveSignalScore * weight;
    weightedScoreDenominator += weight;
    weightedConfidenceNumerator += signal.confidence * emitterWeight(signal);
    if (fit.latencyViolation) {
      latencyViolations += 1;
    }
    if (fit.costViolation) {
      costViolations += 1;
    }
    if (fit.retriesViolation) {
      retriesViolations += 1;
    }
    if (latestObservedAtMs === null || signal.observedAtMs > latestObservedAtMs) {
      latestObservedAtMs = signal.observedAtMs;
    }
    if (oldestObservedAtMs === null || signal.observedAtMs < oldestObservedAtMs) {
      oldestObservedAtMs = signal.observedAtMs;
    }
    if (signal.polarity > 0 || effectiveSignalScore >= 70) {
      positiveCount += 1;
    } else if (signal.polarity < 0 || effectiveSignalScore <= 30) {
      negativeCount += 1;
    } else {
      neutralCount += 1;
    }
    scoredSignals.push({ signal, effectiveSignalScore });
  }

  const sampleSize = evidenceSignals.length;
  const uniqueEmitters = new Set(
    evidenceSignals.map((signal) => signal.emitterId ?? `anonymous:${signal.signalId}`),
  ).size;
  const weightedScore = weightedScoreDenominator > 0 ? weightedScoreNumerator / weightedScoreDenominator : 0;
  const averageConfidence = weightedConfidenceNumerator / sampleSize;
  const conflicts = positiveCount > 0 && negativeCount > 0;
  const stale = latestObservedAtMs === null ? true : nowMs - latestObservedAtMs > policy.maxSignalAgeMs;
  const conflictPenalty = conflicts
    ? Math.round((Math.min(positiveCount, negativeCount) / sampleSize) * 30)
    : 0;
  const stalePenalty = stale ? 15 : 0;
  const score = clamp(Math.round(weightedScore - conflictPenalty - stalePenalty), 0, 100);
  const sampleBonus = Math.min(18, Math.max(sampleSize - 1, 0) * 7);
  const diversityBonus = Math.min(12, uniqueEmitters * 4);
  const freshnessBonus =
    latestObservedAtMs !== null && nowMs - latestObservedAtMs <= 7 * 24 * 60 * 60 * 1000 ? 8 : 0;
  const concentrationPenalty = sampleSize > 1 && uniqueEmitters === 1 ? 4 : 0;
  const confidence = clamp(
    Math.round(
      averageConfidence * 0.65 +
        sampleBonus +
        diversityBonus +
        freshnessBonus -
        conflictPenalty -
        concentrationPenalty,
    ),
    0,
    100,
  );

  const topPositive = scoredSignals
    .filter((entry) => entry.signal.polarity > 0 || entry.effectiveSignalScore >= 70)
    .sort(
      (left, right) =>
        right.effectiveSignalScore - left.effectiveSignalScore ||
        right.signal.observedAtMs - left.signal.observedAtMs,
    )
    .slice(0, 3)
    .map((entry) => buildEvidenceEntry(entry.signal, entry.effectiveSignalScore));
  const topNegative = scoredSignals
    .filter((entry) => entry.signal.polarity < 0 || entry.effectiveSignalScore <= 30)
    .sort(
      (left, right) =>
        left.effectiveSignalScore - right.effectiveSignalScore ||
        right.signal.observedAtMs - left.signal.observedAtMs,
    )
    .slice(0, 3)
    .map((entry) => buildEvidenceEntry(entry.signal, entry.effectiveSignalScore));

  let authorizeDecision = "DENY";
  if (
    score >= policy.allowScore &&
    confidence >= policy.allowConfidence &&
    sampleSize >= policy.minSampleSizeToAllow &&
    !stale &&
    !conflicts
  ) {
    authorizeDecision = "ALLOW";
  } else if (
    activeOverride?.decision === "ask" ||
    score >= policy.askScore ||
    confidence >= policy.askConfidence ||
    positiveCount > 0
  ) {
    authorizeDecision = "ESCALATE";
  }

  const result = {
    view: "local",
    authorizeDecision,
    decision: mapAuthorizeDecision(authorizeDecision),
    score,
    confidence,
    sampleSize,
    uniqueEmitters,
    policy,
    directOverride: null,
    evidence: {
      positiveCount,
      negativeCount,
      neutralCount,
      ignoredSignalCount,
      stale,
      conflicts,
      latencyViolations,
      costViolations,
      retriesViolations,
      latestObservedAt: latestObservedAtMs === null ? null : new Date(latestObservedAtMs).toISOString(),
      oldestObservedAt: oldestObservedAtMs === null ? null : new Date(oldestObservedAtMs).toISOString(),
      topPositive,
      topNegative,
    },
  };
  result.why = buildWhyLines({
    ...result,
    activeOverride,
    positiveCount,
    negativeCount,
    neutralCount,
    stale,
    conflicts,
    ignoredSignalCount,
    latencyViolations,
    costViolations,
    retriesViolations,
  });
  return applyRequestedActionPolicyGate(result, requestedAction);
}

export function authorizeLocalSignals(input) {
  return evaluateLocalSignals(input);
}

function buildDecisionHint(result) {
  const normalizedRiskTier = result.policy?.riskTier ?? "high";
  if (result.authorizeDecision === "ALLOW") {
    return `allow-${normalizedRiskTier}`;
  }
  if (result.authorizeDecision === "ESCALATE") {
    return `escalate-${normalizedRiskTier}`;
  }
  return `deny-${normalizedRiskTier}`;
}

export function rankLocalTargets(input) {
  const payload = ensureRecord(input, "rank input");
  const policy = normalizeSignalPolicy(payload.policy);
  const targets = Array.isArray(payload.targets) ? payload.targets : [];
  const nowMs =
    payload.nowMs === undefined ? Date.now() : normalizeTimestamp(payload.nowMs, "nowMs");

  const ranked = targets.map((candidate, index) => {
    const target = ensureRecord(candidate, `targets[${index}]`);
    const executionSignals = Array.isArray(target.signals)
      ? target.signals.filter((signal) => signal?.signalKind === "execution_outcome")
      : [];
    const evaluation = evaluateLocalSignals({
      policy,
      nowMs,
      signals: Array.isArray(target.signals) ? target.signals : [],
      ignoredSignalCount: target.ignoredSignalCount ?? 0,
    });
    const metrics = summarizeObservationMetrics(executionSignals);
    const policyCaveats = buildRankingPolicyCaveats({
      objective: policy.objective,
      metrics,
      policy,
    });
    return {
      targetKey: ensureNonEmptyString(target.targetKey, `targets[${index}].targetKey`),
      targetId:
        typeof target.targetId === "string" && target.targetId.trim().length > 0
          ? target.targetId.trim()
          : null,
      targetRef:
        typeof target.targetRef === "string" && target.targetRef.trim().length > 0
          ? target.targetRef.trim()
          : null,
      displayName:
        typeof target.displayName === "string" && target.displayName.trim().length > 0
          ? target.displayName.trim()
          : null,
      score: evaluation.score,
      confidence: evaluation.confidence,
      sampleSize: evaluation.sampleSize,
      uniqueEmitters: evaluation.uniqueEmitters,
      decisionHint: buildDecisionHint(evaluation),
      authorizeDecision: evaluation.authorizeDecision,
      why: evaluation.why.slice(0, 3),
      evidence: evaluation.evidence,
      metrics,
      policyCaveats,
    };
  });

  ranked.sort((left, right) => compareRankedCandidates(left, right, policy.objective, policy));

  return {
    view: "local",
    policy,
    objective: policy.objective,
    rankedTargets: ranked,
  };
}
