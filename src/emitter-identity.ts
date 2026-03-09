import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

const ED25519_PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");
const DEFAULT_RECEIPT_SIGNER_FILE = "receipt-signer.ed25519.key";

function ensureNonEmptyString(value: unknown, fieldName: string): string {
  if (typeof value !== "string" || value.trim().length === 0) {
    throw new Error(`${fieldName} must be a non-empty string`);
  }
  return value.trim();
}

function normalizeSeedHex(value: unknown, fieldName: string): string {
  if (typeof value !== "string" || value.trim().length === 0) {
    throw new Error(`${fieldName} must be a non-empty hex string`);
  }
  const normalized = value.trim().toLowerCase().replace(/^0x/, "");
  if (!/^[0-9a-f]{64}$/.test(normalized)) {
    throw new Error(`${fieldName} must contain exactly 32 bytes of hex`);
  }
  return normalized;
}

function ensureReceiptSignerSeedHex(config: Record<string, unknown> | undefined): string {
  if (typeof config?.receiptV2SignerSeedHex === "string" && config.receiptV2SignerSeedHex.trim()) {
    return normalizeSeedHex(config.receiptV2SignerSeedHex, "config.receiptV2SignerSeedHex");
  }

  const trustStorePath = ensureNonEmptyString(config?.trustStorePath, "config.trustStorePath");
  const signerPath =
    typeof config?.receiptV2SignerKeyPath === "string" && config.receiptV2SignerKeyPath.trim()
      ? path.resolve(config.receiptV2SignerKeyPath)
      : path.join(path.dirname(trustStorePath), DEFAULT_RECEIPT_SIGNER_FILE);

  fs.mkdirSync(path.dirname(signerPath), { recursive: true });
  if (fs.existsSync(signerPath)) {
    return normalizeSeedHex(fs.readFileSync(signerPath, "utf8"), "receipt signer seed file");
  }

  const seedHex = crypto.randomBytes(32).toString("hex");
  fs.writeFileSync(signerPath, `${seedHex}\n`, { mode: 0o600 });
  return seedHex;
}

export function buildReceiptSigner(config: Record<string, unknown> | undefined) {
  const seedHex = ensureReceiptSignerSeedHex(config);
  const privateKey = crypto.createPrivateKey({
    key: Buffer.concat([ED25519_PKCS8_PREFIX, Buffer.from(seedHex, "hex")]),
    format: "der",
    type: "pkcs8",
  });
  const publicKeyDer = crypto.createPublicKey(privateKey).export({ format: "der", type: "spki" });
  return {
    algorithm: "ed25519",
    keyId: `ed25519:${crypto.createHash("sha256").update(publicKeyDer).digest("hex").slice(0, 32)}`,
    privateKey,
  };
}

export function resolveStableEmitterIdentity(config: Record<string, unknown> | undefined) {
  const emitterType = ensureNonEmptyString(config?.emitterType ?? "runtime", "config.emitterType");
  const deciderPrincipalId = ensureNonEmptyString(config?.decider, "config.decider");
  const signer = buildReceiptSigner(config);
  return {
    emitterId: `${emitterType}:${deciderPrincipalId}@${signer.keyId}`,
    emitterType,
    deciderPrincipalId,
    signer,
  };
}

export function canonicalizeJson(value: unknown): string {
  if (value === undefined || value === null) {
    return "null";
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw new Error("canonicalizeJson only supports finite numbers");
    }
    return JSON.stringify(value);
  }
  if (typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalizeJson(item)).join(",")}]`;
  }

  const record = value as Record<string, unknown>;
  const keys = Object.keys(record)
    .filter((key) => record[key] !== undefined)
    .sort();
  return `{${keys.map((key) => `${JSON.stringify(key)}:${canonicalizeJson(record[key])}`).join(",")}}`;
}

export function computeCanonicalJsonHash(value: unknown): string {
  return `sha256:${crypto.createHash("sha256").update(canonicalizeJson(value)).digest("hex")}`;
}
