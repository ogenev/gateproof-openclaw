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

export const IDENTITY_ACTION_LINK = "link";
export const IDENTITY_ACTION_STATUS = "status";

const IDENTITY_ACTIONS = new Set([IDENTITY_ACTION_LINK, IDENTITY_ACTION_STATUS]);

function readTargetIdentity(action, fieldName) {
  const payload = ensureRecord(action, fieldName);
  const targetId =
    typeof payload.targetId === "string" && payload.targetId.trim().length > 0
      ? payload.targetId.trim()
      : typeof payload.targetPrincipalId === "string" && payload.targetPrincipalId.trim().length > 0
        ? payload.targetPrincipalId.trim()
        : undefined;
  const targetRef =
    typeof payload.targetRef === "string" && payload.targetRef.trim().length > 0
      ? payload.targetRef.trim()
      : undefined;
  const displayName =
    typeof payload.displayName === "string" && payload.displayName.trim().length > 0
      ? payload.displayName.trim()
      : undefined;
  const verificationState =
    typeof payload.verificationState === "string" && payload.verificationState.trim().length > 0
      ? payload.verificationState.trim()
      : undefined;
  if (!targetId && !targetRef) {
    throw new Error(`${fieldName} must include targetId or targetRef`);
  }
  return {
    targetId,
    targetRef,
    displayName,
    verificationState,
  };
}

export function readIdentityActionInput(event, ctx) {
  if (event && typeof event === "object" && event.gateproofIdentityAction) {
    return event.gateproofIdentityAction;
  }
  if (ctx && typeof ctx === "object" && ctx.gateproofIdentityAction) {
    return ctx.gateproofIdentityAction;
  }
  return undefined;
}

export function normalizeIdentityAction(actionRaw) {
  const action = ensureRecord(actionRaw, "gateproofIdentityAction");
  const actionName = ensureNonEmptyString(action.action, "gateproofIdentityAction.action").toLowerCase();
  if (!IDENTITY_ACTIONS.has(actionName)) {
    throw new Error(
      `gateproofIdentityAction.action must be one of: ${Array.from(IDENTITY_ACTIONS.values()).join(", ")}`,
    );
  }

  if (actionName === IDENTITY_ACTION_LINK) {
    const target = readTargetIdentity(action, "gateproofIdentityAction");
    if (!target.targetId || !target.targetRef) {
      throw new Error("gateproofIdentityAction.link requires both targetId and targetRef");
    }
    return {
      action: IDENTITY_ACTION_LINK,
      target,
      linkProof:
        isRecord(action.linkProof) && Object.keys(action.linkProof).length > 0
          ? action.linkProof
          : { source: "manual" },
    };
  }

  return {
    action: IDENTITY_ACTION_STATUS,
    target: readTargetIdentity(action, "gateproofIdentityAction"),
  };
}
