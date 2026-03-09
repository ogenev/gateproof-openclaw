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

export const RECEIPT_ACTION_GET = "get";
export const RECEIPT_ACTION_INVALIDATE = "invalidate";

const RECEIPT_ACTIONS = new Set([RECEIPT_ACTION_GET, RECEIPT_ACTION_INVALIDATE]);

export function readReceiptActionInput(event, ctx) {
  if (event && typeof event === "object" && event.gateproofReceiptAction) {
    return event.gateproofReceiptAction;
  }
  if (ctx && typeof ctx === "object" && ctx.gateproofReceiptAction) {
    return ctx.gateproofReceiptAction;
  }
  return undefined;
}

export function normalizeReceiptAction(actionRaw) {
  const action = ensureRecord(actionRaw, "gateproofReceiptAction");
  const actionName = ensureNonEmptyString(action.action, "gateproofReceiptAction.action").toLowerCase();
  if (!RECEIPT_ACTIONS.has(actionName)) {
    throw new Error(
      `gateproofReceiptAction.action must be one of: ${Array.from(RECEIPT_ACTIONS.values()).join(", ")}`,
    );
  }

  const receiptId = ensureNonEmptyString(action.receiptId, "gateproofReceiptAction.receiptId");
  if (actionName === RECEIPT_ACTION_GET) {
    return {
      action: RECEIPT_ACTION_GET,
      receiptId,
    };
  }

  return {
    action: RECEIPT_ACTION_INVALIDATE,
    receiptId,
    reason: ensureNonEmptyString(action.reason, "gateproofReceiptAction.reason"),
  };
}
