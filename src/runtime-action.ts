function isRecord(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function readOptionalPositiveNumber(value) {
  if (typeof value !== "number" || !Number.isFinite(value) || value <= 0) {
    return undefined;
  }
  return value;
}

export function deriveRequestedActionFromRuntimeCall(event) {
  const params = isRecord(event?.params) ? event.params : null;
  const actionType =
    typeof event?.toolName === "string" && event.toolName.trim().length > 0 ? event.toolName.trim() : undefined;
  if (!params && !actionType) {
    return null;
  }

  const amountUsd = params
    ? readOptionalPositiveNumber(params.amountUsd ?? params.amount ?? params.amount_usd)
    : undefined;
  const directScope = params?.scope;
  const scope =
    typeof directScope === "string"
      ? directScope.trim() || undefined
      : isRecord(directScope)
        ? directScope
        : params && typeof params.repo === "string" && params.repo.trim().length > 0
          ? {
              repo: params.repo.trim(),
              ...(typeof params.branch === "string" && params.branch.trim().length > 0
                ? { branch: params.branch.trim() }
                : {}),
              ...(typeof params.path === "string" && params.path.trim().length > 0
                ? { path: params.path.trim() }
                : {}),
            }
          : undefined;

  if (!actionType && scope === undefined && amountUsd === undefined) {
    return null;
  }

  return {
    actionType,
    scope,
    amountUsd,
  };
}
