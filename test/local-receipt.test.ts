import test from "node:test";
import assert from "node:assert/strict";
import path from "node:path";

import {
  buildReceiptInvalidation,
  buildLocalInteractionReceipt,
  computeReceiptContentHash,
  deriveNormalizedSignalFromReceipt,
  shouldPersistReceiptForMapping,
  validateReceiptInvalidationV2,
  validateReceiptV2,
} from "../src/local-receipt.js";
import { makeTempDir } from "../testing/helpers.js";

test("shouldPersistReceiptForMapping enables v2 receipt storage for every mapped context", () => {
  assert.equal(shouldPersistReceiptForMapping({ riskTier: "high" }), true);
  assert.equal(shouldPersistReceiptForMapping({ riskTier: "medium" }), true);
  assert.equal(shouldPersistReceiptForMapping({ riskTier: "low" }), true);
});

test("buildLocalInteractionReceipt emits a signed v2 receipt and normalized signal", () => {
  const tmpDir = makeTempDir();
  const trustStorePath = path.join(tmpDir, "trust-store.sqlite");

  const receipt = buildLocalInteractionReceipt({
    config: {
      decider: "0xdecider",
      trustStorePath,
    },
    decision: "allow",
    mapping: {
      contextTag: "gateproof:ctx:code-exec:v2",
      capability: "code-exec",
      taskType: "command_execution",
      riskTier: "high",
      constraints: { ttlSeconds: 60 },
    },
    targetIdentity: {
      targetKey: "0xtarget",
      targetId: "0xtarget",
      identityType: "principal",
      verificationState: "self_asserted",
      displayName: "Exec Agent",
    },
    toolName: "exec",
    params: { command: "echo hi" },
    result: {
      stdout: "hi",
      metrics: {
        latencyMs: 120,
        costUsd: 0.01,
        qualityScore: 97,
        retries: 0,
      },
    },
    createdAtMs: Date.parse("2026-03-06T10:00:00.000Z"),
    sharingPolicy: {
      mode: "aggregate",
      redactions: ["request_body", "response_body"],
    },
  });

  assert.equal(receipt.schemaVersion, "gateproof-receipt-v2");
  assert.equal(receipt.context.contextTag, "gateproof:ctx:code-exec:v2");
  assert.equal(receipt.target.targetId, "0xtarget");
  assert.equal(receipt.outcome.qualityScore, 97);
  assert.equal(receipt.observation.latencyMs, 120);
  assert.equal(receipt.observation.costMicrousd, 10000);
  assert.equal(receipt.sharing.mode, "aggregate");
  assert.equal(receipt.signature.algorithm, "ed25519");
  assert.equal(receipt.emitter.emitterId, `runtime:0xdecider@${receipt.signature.keyId}`);

  const contentHash = computeReceiptContentHash(receipt);
  assert.match(contentHash, /^sha256:[0-9a-f]{64}$/);

  const signal = deriveNormalizedSignalFromReceipt({
    receipt,
    targetKey: "0xtarget",
    contentHash,
    decision: "allow",
    toolName: "exec",
    localDecision: {
      view: "local",
      authorizeDecision: "ALLOW",
      decision: "allow",
      score: 90,
      confidence: 60,
      sampleSize: 3,
      uniqueEmitters: 2,
      evidence: {
        positiveCount: 3,
        negativeCount: 0,
        neutralCount: 0,
        ignoredSignalCount: 0,
        stale: false,
        conflicts: false,
        latestObservedAt: receipt.issuedAt,
        oldestObservedAt: receipt.issuedAt,
        topPositive: [],
        topNegative: [],
      },
      why: ["Seeded decision."],
    },
  });

  assert.equal(signal.schemaVersion, "gateproof-signal-v2");
  assert.equal(signal.signalKind, "execution_outcome");
  assert.equal(signal.contextTag, "gateproof:ctx:code-exec:v2");
  assert.equal(signal.targetKey, "0xtarget");
  assert.equal(signal.details.observation.latencyMs, 120);
  assert.equal(signal.details.observation.costMicrousd, 10000);
  assert.equal(signal.details.sharingMode, "aggregate");
});

test("buildLocalInteractionReceipt reuses the persisted signer seed for a stable key id", () => {
  const tmpDir = makeTempDir();
  const trustStorePath = path.join(tmpDir, "trust-store.sqlite");

  const input = {
    config: {
      decider: "0xdecider",
      trustStorePath,
    },
    decision: "allow",
    mapping: {
      contextTag: "gateproof:ctx:code-exec:v2",
    },
    targetIdentity: {
      targetKey: "0xtarget",
      targetId: "0xtarget",
      identityType: "principal",
      verificationState: "self_asserted",
    },
    toolName: "exec",
    params: {},
    result: {},
    sharingPolicy: {
      mode: "local_only",
      redactions: ["request_body", "response_body"],
    },
  };

  const first = buildLocalInteractionReceipt(input);
  const second = buildLocalInteractionReceipt(input);
  assert.equal(first.signature.keyId, second.signature.keyId);
  assert.equal(first.emitter.emitterId, second.emitter.emitterId);
});

test("validateReceiptV2 rejects invalid issuedAt timestamps", () => {
  const tmpDir = makeTempDir();
  const trustStorePath = path.join(tmpDir, "trust-store.sqlite");
  const receipt = buildLocalInteractionReceipt({
    config: {
      decider: "0xdecider",
      trustStorePath,
    },
    decision: "allow",
    mapping: {
      contextTag: "gateproof:ctx:code-exec:v2",
    },
    targetIdentity: {
      targetKey: "0xtarget",
      targetId: "0xtarget",
      identityType: "principal",
      verificationState: "self_asserted",
    },
    toolName: "exec",
    params: {},
    result: {},
    sharingPolicy: {
      mode: "local_only",
      redactions: [],
    },
  });

  receipt.issuedAt = "not-a-date";
  assert.throws(() => validateReceiptV2(receipt), /RFC 3339 date-time string/);
});

test("validateReceiptInvalidationV2 rejects invalid issuedAt timestamps", () => {
  const tmpDir = makeTempDir();
  const trustStorePath = path.join(tmpDir, "trust-store.sqlite");
  const invalidation = buildReceiptInvalidation({
    config: {
      decider: "0xdecider",
      trustStorePath,
    },
    invalidatesReceiptId: "receipt-1",
    reason: "manual_correction",
    sharingPolicy: {
      mode: "local_only",
      redactions: [],
    },
  });

  invalidation.issuedAt = "still-not-a-date";
  assert.throws(() => validateReceiptInvalidationV2(invalidation), /RFC 3339 date-time string/);
});
