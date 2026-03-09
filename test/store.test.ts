import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";

import { openTrustStore } from "../src/store.js";

function makeTempDbPath() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "gateproof-openclaw-store-test-"));
  return path.join(dir, "trust-store.sqlite");
}

test("local trust store creates v2 schema and persists receipts, signals, aliases, cache, and queue", () => {
  const trustStorePath = makeTempDbPath();
  const store = openTrustStore(trustStorePath);

  store.upsertAgent({
    principalId: "0xdecider",
    displayName: "Decider",
    source: "seed",
    seenAt: 100,
  });
  store.upsertTargetAlias({
    aliasKey: "0xtarget",
    canonicalTargetKey: "0xtarget",
    targetId: "0xtarget",
    identityType: "principal",
    verificationState: "self_asserted",
    source: "seed",
    linkedAt: 101,
  });
  store.upsertTrustedEmitter({
    principalId: "0xcontact",
    trustCircle: "myContacts",
    displayName: "Contact",
    source: "seed",
    createdAt: 102,
    updatedAt: 102,
  });

  store.insertReceipt({
    receiptId: "receipt-v2-1",
    callKey: "session:exec:fingerprint",
    sessionKey: "session",
    decider: "0xdecider",
    targetKey: "0xtarget",
    targetId: "0xtarget",
    toolName: "exec",
    contextTag: "gateproof:ctx:test:v2",
    capability: "code-exec",
    taskType: "command_execution",
    riskTier: "high",
    decision: "allow",
    outcomeStatus: "success",
    qualityScore: 88,
    confidence: 55,
    latencyMs: 120,
    costUsd: 0.02,
    retries: 0,
    createdAt: 500,
    contentHash: "sha256:abc123",
    emitterId: "runtime:0xdecider",
    sharingMode: "local_only",
    receipt: {
      receiptId: "receipt-v2-1",
      schemaVersion: "gateproof-receipt-v2",
      issuedAt: "2026-03-06T12:00:00.000Z",
      emitter: {
        emitterId: "runtime:0xdecider",
        emitterType: "runtime",
        verificationLevel: "self_asserted",
      },
      target: {
        targetId: "0xtarget",
      },
      context: {
        contextTag: "gateproof:ctx:test:v2",
      },
      outcome: {
        status: "success",
        qualityScore: 88,
      },
      sharing: {
        mode: "local_only",
      },
      signature: {
        algorithm: "ed25519",
        keyId: "ed25519:test",
        signature: "0xdeadbeef",
      },
    },
    signal: {
      signalId: "receipt-v2-1:execution_outcome",
      signalKind: "execution_outcome",
      emitterId: "runtime:0xdecider",
      targetKey: "0xtarget",
      targetId: "0xtarget",
      targetRef: null,
      toolName: "exec",
      contextTag: "gateproof:ctx:test:v2",
      capability: "code-exec",
      taskType: "command_execution",
      riskTier: "high",
      decision: "allow",
      outcomeStatus: "success",
      signalScore: 88,
      confidence: 55,
      polarity: 1,
      observedAt: "2026-03-06T12:00:00.000Z",
      signal: {
        details: {
          observation: {
            latencyMs: 120,
          },
        },
      },
    },
  });

  const queueId = store.enqueueUpload({
    payloadKind: "receipt",
    endpointPath: "/v2/receipts",
    targetKey: "0xtarget",
    contextTag: "gateproof:ctx:test:v2",
    payload: {
      receipts: [{ receiptId: "receipt-v2-1" }],
    },
    createdAt: 600,
  });
  const invalidationQueueId = store.enqueueUpload({
    payloadKind: "invalidation",
    endpointPath: "/v2/receipt-invalidations",
    targetKey: "0xtarget",
    contextTag: "gateproof:ctx:test:v2",
    payload: {
      invalidations: [{ invalidatesReceiptId: "receipt-v2-1" }],
    },
    createdAt: 601,
  });
  store.insertTrustCache({
    cacheId: "authorize:0xtarget:gateproof:ctx:test:v2",
    cacheKind: "authorize",
    view: "local",
    targetKey: "0xtarget",
    contextTag: "gateproof:ctx:test:v2",
    decisionId: "why_1",
    score: 88,
    confidence: 55,
    sampleSize: 1,
    uniqueEmitters: 1,
    authorizeDecision: "ALLOW",
    createdAt: 650,
    cache: {
      authorizeDecision: "ALLOW",
    },
  });

  const alias = store.resolveTargetAlias({ aliasKey: "0xtarget" });
  assert.equal(alias.canonicalTargetKey, "0xtarget");

  const receipt = store.getReceipt({ receiptId: "receipt-v2-1" });
  assert.equal(receipt.contextTag, "gateproof:ctx:test:v2");
  assert.equal(receipt.latencyMs, 120);

  const signals = store.listNormalizedSignals({
    targetKey: "0xtarget",
    contextTag: "gateproof:ctx:test:v2",
    limit: 10,
  });
  assert.equal(signals.length, 1);
  assert.equal(signals[0].signalScore, 88);

  const contacts = store.listTrustedEmitters({
    trustCircle: "myContacts",
    limit: 10,
  });
  assert.equal(contacts.length, 1);
  assert.equal(contacts[0].principalId, "0xcontact");

  const uploads = store.listPendingUploads({ nowMs: 601, limit: 10 });
  assert.equal(uploads.length, 2);
  assert.deepEqual(
    uploads.map((upload) => upload.queueId).sort(),
    [invalidationQueueId, queueId].sort(),
  );

  const cache = store.getLatestTrustCache({
    cacheKind: "authorize",
    view: "local",
    targetKey: "0xtarget",
    contextTag: "gateproof:ctx:test:v2",
  });
  assert.equal(cache.decisionId, "why_1");
  assert.equal(cache.authorizeDecision, "ALLOW");

  store.close();

  const db = new DatabaseSync(trustStorePath);
  const tables = db
    .prepare(
      `
        SELECT name
        FROM sqlite_master
        WHERE type = 'table'
          AND name IN (
            'agents',
            'normalized_signals',
            'policy_events',
            'receipt_invalidations',
            'receipts',
            'target_aliases',
            'trusted_emitters',
            'upload_queue',
            'trust_cache',
            'workflow_tickets'
          )
        ORDER BY name
      `,
    )
    .all()
    .map((row) => row.name);
  assert.deepEqual(tables, [
    "agents",
    "normalized_signals",
    "policy_events",
    "receipt_invalidations",
    "receipts",
    "target_aliases",
    "trust_cache",
    "trusted_emitters",
    "upload_queue",
    "workflow_tickets",
  ]);
  db.close();
});

test("workflow tickets are durable, one-time, and expiry-aware", () => {
  const trustStorePath = makeTempDbPath();
  const store = openTrustStore(trustStorePath);

  store.insertWorkflowTicket({
    ticket: "ticket-1",
    ticketType: "gateproof.trustWorkflow.mutation.v2",
    payload: { kind: "trust" },
    source: "workflow:trust",
    createdAt: 100,
    expiresAt: 200,
  });

  const first = store.consumeWorkflowTicket({
    ticket: "ticket-1",
    nowMs: 150,
  });
  assert.equal(first.ticket, "ticket-1");

  const replay = store.consumeWorkflowTicket({
    ticket: "ticket-1",
    nowMs: 151,
  });
  assert.equal(replay, undefined);

  store.insertWorkflowTicket({
    ticket: "ticket-2",
    ticketType: "gateproof.trustWorkflow.mutation.v2",
    payload: { kind: "block" },
    source: "workflow:block",
    createdAt: 100,
    expiresAt: 120,
  });
  store.pruneExpiredWorkflowTickets({ nowMs: 121 });
  const expired = store.consumeWorkflowTicket({
    ticket: "ticket-2",
    nowMs: 121,
  });
  assert.equal(expired, undefined);
  store.close();
});

test("explicit identity linking can rekey existing evidence to a verified target", () => {
  const trustStorePath = makeTempDbPath();
  const store = openTrustStore(trustStorePath);
  const softTargetKey = "sha256:soft-target";
  const canonicalTargetKey = "did:key:z6MkVerifiedTarget";

  store.insertReceipt({
    receiptId: "soft-receipt",
    callKey: "call-soft",
    decider: "0xdecider",
    targetKey: softTargetKey,
    targetRef: "https://example.com/agent",
    toolName: "exec",
    contextTag: "gateproof:ctx:test:v2",
    decision: "allow",
    outcomeStatus: "success",
    qualityScore: 82,
    confidence: 55,
    createdAt: 100,
    contentHash: "sha256:soft",
    emitterId: "runtime:0xdecider",
    sharingMode: "local_only",
    receipt: {
      receiptId: "soft-receipt",
      schemaVersion: "gateproof-receipt-v2",
      issuedAt: "1970-01-01T00:00:00.100Z",
      emitter: {
        emitterId: "runtime:0xdecider",
        emitterType: "runtime",
        verificationLevel: "self_asserted",
      },
      target: {
        targetRef: "https://example.com/agent",
      },
      context: {
        contextTag: "gateproof:ctx:test:v2",
      },
      outcome: {
        status: "success",
        qualityScore: 82,
      },
      sharing: {
        mode: "local_only",
      },
      signature: {
        algorithm: "ed25519",
        keyId: "key-soft",
        signature: "0xsoft",
      },
    },
    signal: {
      signalId: "soft-receipt:execution_outcome",
      signalKind: "execution_outcome",
      emitterId: "runtime:0xdecider",
      targetKey: softTargetKey,
      targetId: null,
      targetRef: "https://example.com/agent",
      toolName: "exec",
      contextTag: "gateproof:ctx:test:v2",
      capability: null,
      taskType: null,
      riskTier: null,
      decision: "allow",
      outcomeStatus: "success",
      signalScore: 82,
      confidence: 55,
      polarity: 1,
      observedAt: "1970-01-01T00:00:00.100Z",
      signal: {
        details: {
          observation: {
            latencyMs: 95,
          },
        },
      },
    },
  });
  store.insertPolicyEvent({
    eventId: "policy-soft",
    eventType: "policy_override",
    emitterId: "runtime:0xdecider",
    targetKey: softTargetKey,
    targetRef: "https://example.com/agent",
    contextTag: "gateproof:ctx:test:v2",
    decision: "allow",
    createdAt: 110,
    event: {
      eventId: "policy-soft",
      schemaVersion: "gateproof-policy-event-v2",
      issuedAt: "1970-01-01T00:00:00.110Z",
      eventType: "policy_override",
      emitter: { emitterId: "runtime:0xdecider" },
      target: { targetRef: "https://example.com/agent" },
      context: { contextTag: "gateproof:ctx:test:v2" },
      decision: "allow",
      reason: "manual",
    },
  });
  store.enqueueUpload({
    queueId: "upload-soft",
    payloadKind: "aggregate",
    endpointPath: "/v2/aggregates",
    targetKey: softTargetKey,
    contextTag: "gateproof:ctx:test:v2",
    payload: { aggregates: [] },
    createdAt: 120,
  });
  store.insertTrustCache({
    cacheId: "cache-soft",
    cacheKind: "authorize",
    view: "local",
    targetKey: softTargetKey,
    contextTag: "gateproof:ctx:test:v2",
    score: 82,
    confidence: 55,
    sampleSize: 1,
    uniqueEmitters: 1,
    authorizeDecision: "ALLOW",
    createdAt: 130,
    cache: { authorizeDecision: "ALLOW" },
  });

  const rekeyed = store.rekeyTargetEvidence({
    fromTargetKey: softTargetKey,
    toTargetKey: canonicalTargetKey,
    targetId: canonicalTargetKey,
    targetRef: "https://example.com/agent",
  });

  assert.equal(rekeyed.receipts, 1);
  assert.equal(rekeyed.signals, 1);
  assert.equal(rekeyed.policyEvents, 1);
  assert.equal(rekeyed.uploads, 1);
  assert.equal(rekeyed.trustCache, 1);

  const receipt = store.getReceipt({ receiptId: "soft-receipt" });
  assert.equal(receipt.targetKey, canonicalTargetKey);
  assert.equal(receipt.targetId, canonicalTargetKey);

  const signals = store.listNormalizedSignals({
    targetKey: canonicalTargetKey,
    contextTag: "gateproof:ctx:test:v2",
    limit: 10,
  });
  assert.equal(signals.length, 1);
  assert.equal(signals[0].targetKey, canonicalTargetKey);

  const uploads = store.listUploads({ limit: 10 });
  assert.equal(uploads[0].targetKey, canonicalTargetKey);

  const cache = store.getLatestTrustCache({
    cacheKind: "authorize",
    view: "local",
    targetKey: canonicalTargetKey,
    contextTag: "gateproof:ctx:test:v2",
  });
  assert.equal(cache.targetKey, canonicalTargetKey);

  store.close();
});

test("retention helpers prune old receipts, uploads, and trust cache entries", () => {
  const trustStorePath = makeTempDbPath();
  const store = openTrustStore(trustStorePath);

  store.insertReceipt({
    receiptId: "old-receipt",
    callKey: "call-old",
    decider: "0xdecider",
    targetKey: "0xtarget",
    targetId: "0xtarget",
    toolName: "exec",
    contextTag: "gateproof:ctx:test:v2",
    decision: "allow",
    outcomeStatus: "success",
    qualityScore: 80,
    confidence: 50,
    createdAt: 100,
    contentHash: "sha256:old",
    emitterId: "runtime:0xdecider",
    sharingMode: "local_only",
    receipt: {
      receiptId: "old-receipt",
      schemaVersion: "gateproof-receipt-v2",
      issuedAt: "1970-01-01T00:00:00.100Z",
      emitter: {
        emitterId: "runtime:0xdecider",
        emitterType: "runtime",
        verificationLevel: "self_asserted",
      },
      target: { targetId: "0xtarget" },
      context: { contextTag: "gateproof:ctx:test:v2" },
      outcome: { status: "success", qualityScore: 80 },
      sharing: { mode: "local_only" },
      signature: { algorithm: "ed25519", keyId: "key", signature: "0x1" },
    },
    signal: {
      signalId: "old-receipt:execution_outcome",
      signalKind: "execution_outcome",
      emitterId: "runtime:0xdecider",
      targetKey: "0xtarget",
      targetId: "0xtarget",
      targetRef: null,
      toolName: "exec",
      contextTag: "gateproof:ctx:test:v2",
      capability: null,
      taskType: null,
      riskTier: null,
      decision: "allow",
      outcomeStatus: "success",
      signalScore: 80,
      confidence: 50,
      polarity: 1,
      observedAt: "1970-01-01T00:00:00.100Z",
      signal: {},
    },
  });
  store.enqueueUpload({
    queueId: "old-upload",
    payloadKind: "receipt",
    endpointPath: "/v2/receipts",
    payload: { receipts: [] },
    createdAt: 100,
  });
  store.insertTrustCache({
    cacheId: "cache-old",
    cacheKind: "authorize",
    view: "local",
    targetKey: "0xtarget",
    contextTag: "gateproof:ctx:test:v2",
    score: 80,
    confidence: 50,
    sampleSize: 1,
    uniqueEmitters: 1,
    authorizeDecision: "ALLOW",
    createdAt: 100,
    cache: { authorizeDecision: "ALLOW" },
  });

  assert.equal(store.pruneReceiptsAndSignals({ beforeMs: 101 }), 1);
  assert.equal(store.pruneUploads({ beforeMs: 101 }), 1);
  assert.equal(store.pruneTrustCache({ beforeMs: 101 }), 1);
  store.close();
});
