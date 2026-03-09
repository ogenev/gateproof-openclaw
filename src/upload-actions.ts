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

const UPLOAD_ACTIONS = new Set(["status", "preview", "flush"]);

export function readUploadActionInput(event, ctx) {
  if (event && typeof event === "object" && event.gateproofUploadAction) {
    return event.gateproofUploadAction;
  }
  if (ctx && typeof ctx === "object" && ctx.gateproofUploadAction) {
    return ctx.gateproofUploadAction;
  }
  return undefined;
}

export function normalizeUploadAction(actionRaw) {
  const action = ensureRecord(actionRaw, "gateproofUploadAction");
  const actionName = ensureNonEmptyString(action.action, "gateproofUploadAction.action").toLowerCase();
  if (!UPLOAD_ACTIONS.has(actionName)) {
    throw new Error(
      `gateproofUploadAction.action must be one of: ${Array.from(UPLOAD_ACTIONS.values()).join(", ")}`,
    );
  }
  return {
    action: actionName,
    limit:
      action.limit === undefined || action.limit === null
        ? 20
        : Number.isInteger(action.limit) && action.limit > 0
          ? action.limit
          : (() => {
              throw new Error("gateproofUploadAction.limit must be a positive integer when set");
            })(),
    receiptId:
      typeof action.receiptId === "string" && action.receiptId.trim().length > 0
        ? action.receiptId.trim()
        : undefined,
    targetId:
      typeof action.targetId === "string" && action.targetId.trim().length > 0
        ? action.targetId.trim()
        : typeof action.targetPrincipalId === "string" && action.targetPrincipalId.trim().length > 0
          ? action.targetPrincipalId.trim()
          : undefined,
    targetRef:
      typeof action.targetRef === "string" && action.targetRef.trim().length > 0
        ? action.targetRef.trim()
        : undefined,
    contextTag:
      typeof action.contextTag === "string" && action.contextTag.trim().length > 0
        ? action.contextTag.trim()
        : undefined,
  };
}
