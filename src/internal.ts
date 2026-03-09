import fs from "node:fs";
import path from "node:path";

export const DECISION_ALLOW = "allow";
export const DECISION_ASK = "ask";
export const DECISION_DENY = "deny";
export const ASK_MODE_BLOCK = "block";
const ASK_MODE_ALLOW = "allow";
const EMITTER_TYPES = new Set(["runtime", "gateway", "device", "service"]);
const EMITTER_VERIFICATION_LEVELS = new Set(["self_asserted", "verified", "attested"]);

const DECISIONS = new Set([DECISION_ALLOW, DECISION_ASK, DECISION_DENY]);
const ASK_MODES = new Set([ASK_MODE_BLOCK, ASK_MODE_ALLOW]);
const DEFAULT_REQUEST_TIMEOUT_MS = 5_000;
const DEFAULT_TRUST_STORE_PATH = ".gateproof/local-trust.db";

function isRecord(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function ensureRecord(value, name) {
  if (!isRecord(value)) {
    throw new Error(`${name} must be an object`);
  }
  return value;
}

function readRequiredString(obj, key) {
  const value = obj[key];
  if (typeof value !== "string" || value.trim().length === 0) {
    throw new Error(`pluginConfig.${key} must be a non-empty string`);
  }
  return value.trim();
}

function readOptionalString(obj, key) {
  const value = obj[key];
  if (value === undefined || value === null) {
    return undefined;
  }
  if (typeof value !== "string") {
    throw new Error(`pluginConfig.${key} must be a string when set`);
  }
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : undefined;
}

function readOptionalNumber(obj, key, fallback) {
  const value = obj[key];
  if (value === undefined || value === null) {
    return fallback;
  }
  if (typeof value !== "number" || !Number.isFinite(value) || value <= 0) {
    throw new Error(`pluginConfig.${key} must be a positive number when set`);
  }
  return Math.floor(value);
}

function readOptionalBoolean(obj, key, fallback) {
  const value = obj[key];
  if (value === undefined || value === null) {
    return fallback;
  }
  if (typeof value !== "boolean") {
    throw new Error(`pluginConfig.${key} must be a boolean when set`);
  }
  return value;
}

function readOptionalEnum(obj, key, allowed, fallback) {
  const value = obj[key];
  if (value === undefined || value === null) {
    return fallback;
  }
  if (typeof value !== "string" || !allowed.has(value)) {
    throw new Error(
      `pluginConfig.${key} must be one of: ${Array.from(allowed.values()).join(", ")}`,
    );
  }
  return value;
}

function resolvePath(api, rawPath) {
  if (typeof api.resolvePath === "function") {
    return api.resolvePath(rawPath);
  }
  if (path.isAbsolute(rawPath)) {
    return rawPath;
  }
  return path.resolve(process.cwd(), rawPath);
}

function ensureKnownKeys(value, allowedKeys, fieldName) {
  for (const key of Object.keys(value)) {
    if (!allowedKeys.has(key)) {
      throw new Error(`${fieldName}.${key} is not supported`);
    }
  }
}

const TOOL_MAP_ENTRY_KEYS = new Set([
  "pattern",
  "contextTag",
  "capability",
  "taskType",
  "riskTier",
  "constraints",
  "policy",
]);

export function parseConfig(api) {
  const raw = ensureRecord(api.pluginConfig ?? {}, "pluginConfig");
  const toolMapPath = resolvePath(api, readRequiredString(raw, "toolMapPath"));
  const trustStorePath = resolvePath(
    api,
    readOptionalString(raw, "trustStorePath") ?? DEFAULT_TRUST_STORE_PATH,
  );
  const receiptOutDirRaw = readOptionalString(raw, "receiptOutDir");
  const receiptOutDir = receiptOutDirRaw ? resolvePath(api, receiptOutDirRaw) : undefined;
  const apiBaseUrl = readOptionalString(raw, "apiBaseUrl");

  return {
    apiBaseUrl,
    decider: readRequiredString(raw, "decider"),
    tenantId: readOptionalString(raw, "tenantId"),
    emitterType: readOptionalEnum(raw, "emitterType", EMITTER_TYPES, "runtime"),
    emitterVerificationLevel: readOptionalEnum(
      raw,
      "emitterVerificationLevel",
      EMITTER_VERIFICATION_LEVELS,
      "self_asserted",
    ),
    targetPrincipalId: readOptionalString(raw, "targetPrincipalId"),
    toolMapPath,
    trustStorePath,
    receiptOutDir,
    receiptV2SignerSeedHex: readOptionalString(raw, "receiptV2SignerSeedHex"),
    receiptV2SignerKeyPath: readOptionalString(raw, "receiptV2SignerKeyPath"),
    failOpen: readOptionalBoolean(raw, "failOpen", false),
    askMode: readOptionalEnum(raw, "askMode", ASK_MODES, ASK_MODE_BLOCK),
    unmappedDecision: readOptionalEnum(
      raw,
      "unmappedDecision",
      new Set([DECISION_DENY, DECISION_ASK]),
      DECISION_DENY,
    ),
    requestTimeoutMs: readOptionalNumber(raw, "requestTimeoutMs", DEFAULT_REQUEST_TIMEOUT_MS),
  };
}

export function loadToolMap(toolMapPath) {
  const rawText = fs.readFileSync(toolMapPath, "utf8");
  const parsed = JSON.parse(rawText);
  const obj = ensureRecord(parsed, "tool map");
  const entries = obj.entries;
  if (!Array.isArray(entries) || entries.length === 0) {
    throw new Error("tool map must contain a non-empty entries array");
  }

  return entries.map((entry, index) => {
    const item = ensureRecord(entry, `tool map entry at index ${index}`);
    ensureKnownKeys(item, TOOL_MAP_ENTRY_KEYS, `tool map entry ${index}`);
    const pattern = readRequiredString(item, "pattern");
    const contextTag = readRequiredString(item, "contextTag");

    let regex;
    try {
      regex = new RegExp(pattern);
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      throw new Error(`tool map entry ${index} has invalid pattern: ${message}`, {
        cause: error,
      });
    }

    return {
      pattern,
      regex,
      contextTag,
      capability: readOptionalString(item, "capability"),
      taskType: readOptionalString(item, "taskType"),
      riskTier: readOptionalString(item, "riskTier"),
      constraints: isRecord(item.constraints) ? item.constraints : undefined,
      policy: isRecord(item.policy) ? item.policy : undefined,
    };
  });
}

export function findToolMapping(entries, toolName) {
  for (const entry of entries) {
    if (entry.regex.test(toolName)) {
      return entry;
    }
  }
  return undefined;
}

export function buildCallKey(sessionKey, toolName, params) {
  const payload = JSON.stringify(params ?? {});
  const fingerprint = Buffer.from(payload).toString("base64url").slice(0, 32);
  return `${sessionKey ?? "no-session"}:${toolName}:${fingerprint}`;
}

export function queuePush(map, key, value) {
  const existing = map.get(key);
  if (existing) {
    existing.push(value);
    return;
  }
  map.set(key, [value]);
}

export function queueShift(map, key) {
  const queue = map.get(key);
  if (!queue || queue.length === 0) {
    return undefined;
  }
  const value = queue.shift();
  if (queue.length === 0) {
    map.delete(key);
  }
  return value;
}

export function normalizeDecision(value) {
  const normalized = typeof value === "string" ? value.toLowerCase() : "";
  if (!DECISIONS.has(normalized)) {
    throw new Error(`unsupported GateProof decision: ${String(value)}`);
  }
  return normalized;
}

function sanitizeFileToken(value) {
  return value.replace(/[^a-zA-Z0-9._-]/g, "_");
}

export function persistReceipt(config, meta) {
  if (!config.receiptOutDir) {
    return undefined;
  }
  fs.mkdirSync(config.receiptOutDir, { recursive: true });
  const timestamp = new Date().toISOString().replace(/[:.]/g, "-");
  const artifact = meta?.artifact ?? meta?.receipt ?? meta?.invalidation;
  if (!artifact || typeof artifact !== "object") {
    throw new Error("persistReceipt requires meta.artifact or meta.receipt or meta.invalidation");
  }
  const artifactId =
    typeof artifact.receiptId === "string" && artifact.receiptId.trim().length > 0
      ? artifact.receiptId.trim()
      : typeof artifact.invalidationId === "string" && artifact.invalidationId.trim().length > 0
        ? artifact.invalidationId.trim()
        : "artifact";
  const prefix =
    typeof meta?.kind === "string" && meta.kind.trim().length > 0
      ? meta.kind.trim()
      : typeof artifact.receiptId === "string"
        ? "receipt"
        : "invalidation";
  const toolName =
    typeof meta?.toolName === "string" && meta.toolName.trim().length > 0 ? `${sanitizeFileToken(meta.toolName)}_` : "";
  const fileName = `${timestamp}_${sanitizeFileToken(prefix)}_${toolName}${sanitizeFileToken(artifactId)}.json`;
  const outputPath = path.join(config.receiptOutDir, fileName);
  fs.writeFileSync(outputPath, JSON.stringify(artifact, null, 2));
  return outputPath;
}

export function buildDecisionBlockReason(decision, mapping) {
  const contextLabel = mapping.contextTag;
  if (decision === DECISION_DENY) {
    return `GateProof DENY for tool '${mapping.pattern}' (${contextLabel})`;
  }
  return `GateProof ESCALATE for tool '${mapping.pattern}' (${contextLabel}); operator approval required`;
}

export function addReceiptMetadataToMessage(message, receiptSummary) {
  if (!isRecord(message)) {
    return undefined;
  }
  const metadata = isRecord(message.metadata) ? { ...message.metadata } : {};
  metadata.gateproof = {
    decision: receiptSummary.decision,
    authorizeDecision: receiptSummary.authorizeDecision ?? null,
    decisionId: receiptSummary.decisionId ?? null,
    score: receiptSummary.score ?? null,
    confidence: receiptSummary.confidence ?? null,
    sampleSize: receiptSummary.sampleSize ?? null,
    uniqueEmitters: receiptSummary.uniqueEmitters ?? null,
    contextTag: receiptSummary.contextTag ?? null,
    targetKey: receiptSummary.targetKey ?? null,
    sharingMode: receiptSummary.sharingMode ?? null,
    receiptPath: receiptSummary.receiptPath,
  };
  return { ...message, metadata };
}
