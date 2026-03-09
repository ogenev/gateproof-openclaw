import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { createServer } from "node:http";

import {
  buildLocalInteractionReceipt,
  computeReceiptContentHash,
  deriveNormalizedSignalFromReceipt,
} from "../src/local-receipt.js";
import { resolveStableEmitterIdentity } from "../src/emitter-identity.js";
import { openTrustStore } from "../src/store.js";
import { resolveTargetIdentity } from "../src/target-identity.js";

export const DECIDER_PRINCIPAL_ID = "0xdecider000000000000000000000000000000000001";
export const TARGET_PRINCIPAL_ID = "0xtarget000000000000000000000000000000000001";
export const EXEC_CONTEXT_TAG = "gateproof:ctx:code-exec:v2";

function sanitizeFileToken(value) {
  return String(value)
    .trim()
    .replace(/[^a-zA-Z0-9._-]/g, "_");
}

function visibleTargetId(targetIdentity) {
  if (typeof targetIdentity?.targetId !== "string" || targetIdentity.targetId.trim().length === 0) {
    return null;
  }
  if (targetIdentity?.targetRef && targetIdentity?.explicitLink === false) {
    return null;
  }
  return targetIdentity.targetId.trim();
}

export function makeTempDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), "gateproof-openclaw-test-"));
}

export function writeToolMap(filePath, overrides = {}) {
  const toolMap = {
    version: 2,
    entries: [
      {
        pattern: "^exec$",
        contextTag: EXEC_CONTEXT_TAG,
        capability: "code-exec",
        taskType: "command_execution",
        riskTier: "high",
        constraints: { ttlSeconds: 60 },
        ...(overrides.entry ?? {}),
      },
    ],
  };
  fs.writeFileSync(filePath, JSON.stringify(toolMap, null, 2));
}

export function createMockApi({ pluginConfig, rootDir }) {
  const hooks = new Map();
  const logs = { info: [], warn: [], error: [], debug: [] };

  const api = {
    id: "gateproof-openclaw",
    name: "GateProof OpenClaw",
    source: "test",
    config: {},
    pluginConfig,
    logger: {
      info(message) {
        logs.info.push(message);
      },
      warn(message) {
        logs.warn.push(message);
      },
      error(message) {
        logs.error.push(message);
      },
      debug(message) {
        logs.debug.push(message);
      },
    },
    resolvePath(input) {
      if (path.isAbsolute(input)) {
        return input;
      }
      return path.join(rootDir, input);
    },
    on(hookName, handler) {
      hooks.set(hookName, handler);
    },
  };

  return { api, hooks, logs };
}

function buildSeedTargetIdentity({ targetPrincipalId, targetRef }) {
  return resolveTargetIdentity(
    { targetPrincipalId, decider: DECIDER_PRINCIPAL_ID, trustStorePath: "/tmp/seed.db" },
    {},
    {
      targetId: targetPrincipalId,
      targetRef,
    },
  );
}

export function seedExecutionSignals({
  trustStorePath,
  emitterPrincipalId = DECIDER_PRINCIPAL_ID,
  targetPrincipalId = TARGET_PRINCIPAL_ID,
  targetRef,
  contextTag = EXEC_CONTEXT_TAG,
  capability = "code-exec",
  taskType = "command_execution",
  riskTier = "high",
  decision = "allow",
  count = 1,
  toolName = "exec",
  createdAtMs,
  latencyMs = 100,
  costUsd = 0.01,
  qualityScore = 90,
  retries = 0,
}) {
  const store = openTrustStore(trustStorePath);
  const baseTimeMs =
    Number.isInteger(createdAtMs) && createdAtMs > 0 ? createdAtMs : Date.now() - count * 1_000;
  const signerKeyPath = path.join(
    path.dirname(trustStorePath),
    `seed-${sanitizeFileToken(emitterPrincipalId)}.ed25519.key`,
  );
  const targetIdentity = buildSeedTargetIdentity({ targetPrincipalId, targetRef });

  try {
    const targetToken = sanitizeFileToken(targetIdentity.targetKey);
    for (let index = 0; index < count; index += 1) {
      const issuedAtMs = baseTimeMs + index * 1_000;
      const receipt = buildLocalInteractionReceipt({
        config: {
          decider: emitterPrincipalId,
          trustStorePath,
          receiptV2SignerKeyPath: signerKeyPath,
        },
        decision,
        mapping: {
          contextTag,
          capability,
          taskType,
          riskTier,
        },
        targetIdentity,
        toolName,
        params: {
          seeded: true,
          index,
        },
        result: {
          ok: true,
          index,
          metrics: {
            latencyMs: latencyMs + index,
            costUsd,
            qualityScore,
            retries,
          },
        },
        createdAtMs: issuedAtMs,
        receiptId: `seed-exec-${sanitizeFileToken(emitterPrincipalId)}-${targetToken}-${index}`,
        sharingPolicy: {
          mode: "local_only",
          redactions: ["request_body", "response_body"],
        },
      });
      const contentHash = computeReceiptContentHash(receipt);
      const signal = deriveNormalizedSignalFromReceipt({
        receipt,
        targetKey: targetIdentity.targetKey,
        contentHash,
        decision,
        toolName,
        localDecision: {
          view: "local",
          authorizeDecision: decision === "allow" ? "ALLOW" : "ESCALATE",
          decision,
          score: 90,
          confidence: 55,
          sampleSize: count,
          uniqueEmitters: 1,
          evidence: {
            positiveCount: count,
            negativeCount: 0,
            neutralCount: 0,
            ignoredSignalCount: 0,
            stale: false,
            conflicts: false,
            latencyViolations: 0,
            costViolations: 0,
            retriesViolations: 0,
            latestObservedAt: new Date(issuedAtMs).toISOString(),
            oldestObservedAt: new Date(issuedAtMs).toISOString(),
            topPositive: [],
            topNegative: [],
          },
          why: ["Seeded execution evidence for tests."],
        },
      });
      store.insertReceipt({
        callKey: `seed-call-${sanitizeFileToken(emitterPrincipalId)}-${targetToken}-${index}`,
        sessionKey: `seed-session-${sanitizeFileToken(emitterPrincipalId)}-${targetToken}`,
        decider: emitterPrincipalId,
        targetKey: targetIdentity.targetKey,
        targetId: receipt.target.targetId ?? null,
        targetRef: receipt.target.targetRef ?? null,
        toolName,
        contextTag,
        capability,
        taskType,
        riskTier,
        decision,
        outcomeStatus: receipt.outcome.status,
        qualityScore: receipt.outcome.qualityScore,
        confidence: signal.confidence,
        latencyMs: receipt.observation?.latencyMs ?? null,
        costUsd:
          typeof receipt.observation?.costMicrousd === "number"
            ? receipt.observation.costMicrousd / 1_000_000
            : null,
        retries: receipt.observation?.retries ?? null,
        createdAt: issuedAtMs,
        emitterId: receipt.emitter.emitterId,
        contentHash,
        sharingMode: receipt.sharing.mode,
        receiptId: receipt.receiptId,
        receipt,
        signal,
      });
    }
  } finally {
    store.close();
  }
}

export function seedPolicyOverrideSignal({
  trustStorePath,
  emitterPrincipalId = DECIDER_PRINCIPAL_ID,
  targetPrincipalId = TARGET_PRINCIPAL_ID,
  targetRef,
  contextTag = EXEC_CONTEXT_TAG,
  capability = "code-exec",
  taskType = "command_execution",
  riskTier = "high",
  action = "block",
  createdAtMs,
}) {
  const store = openTrustStore(trustStorePath);
  const issuedAtMs =
    Number.isInteger(createdAtMs) && createdAtMs > 0 ? createdAtMs : Date.now() - 1_000;
  const decision = action === "block" ? "deny" : "allow";
  const targetIdentity = buildSeedTargetIdentity({ targetPrincipalId, targetRef });
  const emitterIdentity = resolveStableEmitterIdentity({
    decider: emitterPrincipalId,
    trustStorePath,
  });

  try {
    const eventId = `seed-override-${sanitizeFileToken(emitterPrincipalId)}-${sanitizeFileToken(action)}`;
    store.insertPolicyEvent({
      eventId,
      eventType: "policy_override",
      emitterId: emitterIdentity.emitterId,
      targetKey: targetIdentity.targetKey,
      targetId: visibleTargetId(targetIdentity),
      targetRef: targetIdentity.targetRef ?? null,
      contextTag,
      capability,
      taskType,
      riskTier,
      decision,
      createdAt: issuedAtMs,
      event: {
        eventId,
        schemaVersion: "gateproof-policy-event-v2",
        issuedAt: new Date(issuedAtMs).toISOString(),
        eventType: "policy_override",
        emitter: { emitterId: emitterIdentity.emitterId },
        target: {
          targetId: visibleTargetId(targetIdentity),
          targetRef: targetIdentity.targetRef ?? null,
        },
        context: { contextTag, capability, taskType, riskTier },
        decision,
        reason: action,
      },
    });
    store.insertSignal({
      sourceId: eventId,
      signal: {
        schemaVersion: "gateproof-signal-v2",
        signalId: `${eventId}:policy_override`,
        signalKind: "policy_override",
        sourceEventId: eventId,
        emitterId: emitterIdentity.emitterId,
        targetKey: targetIdentity.targetKey,
        targetId: visibleTargetId(targetIdentity),
        targetRef: targetIdentity.targetRef ?? null,
        toolName: "exec",
        contextTag,
        capability,
        taskType,
        riskTier,
        decision,
        outcomeStatus: "policy_override",
        signalScore: decision === "allow" ? 100 : 0,
        confidence: 95,
        polarity: decision === "allow" ? 1 : -1,
        observedAt: new Date(issuedAtMs).toISOString(),
        details: {
          userApproved: decision === "allow",
          observation: null,
          receiptConstraints: null,
          sharingMode: "local_only",
          sharingRedacted: false,
          emitterVerificationLevel: "self_asserted",
          targetVerificationState: targetIdentity.verificationState ?? null,
          askAction: {
            action,
            persistedOverride: true,
            userApproved: decision === "allow",
            expiresAtU64: null,
            ttlSeconds: null,
          },
          whySnapshot: ["Seeded policy override for tests."],
        },
      },
    });
  } finally {
    store.close();
  }
}

export async function startV2UploadServer({ onRequest } = {}) {
  const requests = [];
  const server = createServer((req, res) => {
    const url = new URL(req.url ?? "/", "http://127.0.0.1");
    const chunks = [];
    req.on("data", (chunk) => chunks.push(chunk));
    req.on("end", async () => {
      const raw = Buffer.concat(chunks).toString("utf8");
      const payload = raw.length > 0 ? JSON.parse(raw) : null;
      requests.push({
        method: req.method ?? "GET",
        path: url.pathname,
        payload,
      });
      if (typeof onRequest === "function") {
        await onRequest({ method: req.method ?? "GET", path: url.pathname, payload });
      }
      if (
        url.pathname === "/v2/receipts" ||
        url.pathname === "/v2/aggregates" ||
        url.pathname === "/v2/receipt-invalidations"
      ) {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ ok: true }));
        return;
      }
      res.writeHead(404, { "content-type": "application/json" });
      res.end(JSON.stringify({ error: "not found" }));
    });
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  if (!address || typeof address === "string") {
    throw new Error("failed to resolve mock server address");
  }

  return {
    apiBaseUrl: `http://127.0.0.1:${address.port}`,
    requests,
    close: async () => {
      await new Promise((resolve, reject) => {
        server.close((error) => {
          if (error) {
            reject(error);
            return;
          }
          resolve(undefined);
        });
      });
    },
  };
}

export function basePluginConfig({
  apiBaseUrl,
  toolMapPath,
  receiptOutDir,
  trustStorePath,
  trustCircles,
  agentCards,
  trustWorkflows,
  sharing,
  retention,
  failOpen,
  askMode,
  unmappedDecision,
  targetPrincipalId,
}) {
  const config = {
    decider: DECIDER_PRINCIPAL_ID,
    targetPrincipalId: targetPrincipalId ?? TARGET_PRINCIPAL_ID,
    toolMapPath,
    receiptOutDir,
    trustStorePath,
    failOpen,
    askMode,
    unmappedDecision,
  };
  if (trustCircles && typeof trustCircles === "object") {
    config.trustCircles = trustCircles;
  }
  if (agentCards && typeof agentCards === "object") {
    config.agentCards = agentCards;
  }
  if (trustWorkflows && typeof trustWorkflows === "object") {
    config.trustWorkflows = trustWorkflows;
  }
  if (sharing && typeof sharing === "object") {
    config.sharing = sharing;
  }
  if (retention && typeof retention === "object") {
    config.retention = retention;
  }
  if (typeof apiBaseUrl === "string" && apiBaseUrl.trim().length > 0) {
    config.apiBaseUrl = apiBaseUrl;
  }
  return config;
}
