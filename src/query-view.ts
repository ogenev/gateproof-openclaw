export const QUERY_VIEW_LOCAL = "local";

export const QUERY_VIEW_FALLBACK_ALLOW_LOCAL = "allow_local_fallback";
export const QUERY_VIEW_FALLBACK_REQUIRE_EXACT = "require_exact_view";

function ensureNonEmptyString(value, fieldName) {
  if (typeof value !== "string" || value.trim().length === 0) {
    throw new Error(`${fieldName} must be a non-empty string`);
  }
  return value.trim();
}

function readRequestedView(policy) {
  if (typeof policy?.view === "string" && policy.view.trim().length > 0) {
    return policy.view.trim();
  }
  return QUERY_VIEW_LOCAL;
}

function readFallbackBehavior(policy, requestedView) {
  if (policy?.fallbackBehavior === undefined || policy?.fallbackBehavior === null) {
    return requestedView === QUERY_VIEW_LOCAL
      ? QUERY_VIEW_FALLBACK_ALLOW_LOCAL
      : QUERY_VIEW_FALLBACK_REQUIRE_EXACT;
  }
  const fallbackBehavior = ensureNonEmptyString(policy.fallbackBehavior, "policy.fallbackBehavior");
  if (
    fallbackBehavior !== QUERY_VIEW_FALLBACK_ALLOW_LOCAL &&
    fallbackBehavior !== QUERY_VIEW_FALLBACK_REQUIRE_EXACT
  ) {
    throw new Error(
      "policy.fallbackBehavior must be one of: allow_local_fallback, require_exact_view",
    );
  }
  return fallbackBehavior;
}

export function resolveLocalQueryView(policy) {
  const requestedView = readRequestedView(policy);
  const fallbackBehavior = readFallbackBehavior(policy, requestedView);
  if (requestedView === QUERY_VIEW_LOCAL) {
    return {
      requestedView,
      effectiveView: QUERY_VIEW_LOCAL,
      fallbackBehavior,
      fallbackUsed: false,
      supported: true,
      source: "local_only",
    };
  }
  if (fallbackBehavior === QUERY_VIEW_FALLBACK_ALLOW_LOCAL) {
    return {
      requestedView,
      effectiveView: QUERY_VIEW_LOCAL,
      fallbackBehavior,
      fallbackUsed: true,
      supported: true,
      source: "local_only",
    };
  }
  return {
    requestedView,
    effectiveView: requestedView,
    fallbackBehavior,
    fallbackUsed: false,
    supported: false,
    source: "unavailable",
  };
}

export function buildUnsupportedViewEvaluation(viewState) {
  const requestedView = ensureNonEmptyString(viewState?.requestedView, "viewState.requestedView");
  const fallbackBehavior = ensureNonEmptyString(
    viewState?.fallbackBehavior,
    "viewState.fallbackBehavior",
  );
  return {
    authorizeDecision: "ESCALATE",
    decision: "ask",
    score: 0,
    confidence: 0,
    sampleSize: 0,
    uniqueEmitters: 0,
    policy: {
      view: requestedView,
      fallbackBehavior,
    },
    directOverride: null,
    evidence: {
      positiveCount: 0,
      negativeCount: 0,
      neutralCount: 0,
      ignoredSignalCount: 0,
      stale: true,
      conflicts: false,
      latestObservedAt: null,
      oldestObservedAt: null,
      topPositive: [],
      topNegative: [],
    },
    why: [
      `Requested view ${requestedView} is unavailable in the local-only plugin runtime.`,
      `Set fallbackBehavior=${QUERY_VIEW_FALLBACK_ALLOW_LOCAL} to evaluate the local view instead.`,
    ],
  };
}

export function appendViewFallbackWhy(evaluation, viewState) {
  if (!viewState?.fallbackUsed) {
    return evaluation;
  }
  const why = Array.isArray(evaluation?.why) ? evaluation.why : [];
  return {
    ...evaluation,
    why: [
      `Requested view ${viewState.requestedView}; fell back to local view under ${viewState.fallbackBehavior}.`,
      ...why,
    ],
  };
}

export function buildAuthorizeGrant(policy, authorizeDecision) {
  if (authorizeDecision !== "ALLOW" || !policy || typeof policy !== "object") {
    return null;
  }
  const grant = {};
  if (Number.isInteger(policy.grantTtlSeconds) && policy.grantTtlSeconds > 0) {
    grant.ttlSeconds = policy.grantTtlSeconds;
  }
  if (typeof policy.amountCapUsd === "number" && Number.isFinite(policy.amountCapUsd) && policy.amountCapUsd > 0) {
    grant.amountCapUsd = policy.amountCapUsd;
  }
  if (typeof policy.scope === "string" && policy.scope.trim().length > 0) {
    grant.scope = policy.scope.trim();
  } else if (policy.scope && typeof policy.scope === "object" && !Array.isArray(policy.scope)) {
    grant.scope = { ...policy.scope };
  }
  return Object.keys(grant).length > 0 ? grant : null;
}
