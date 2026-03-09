import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";

import registerGateProofOpenClawPlugin from "../index.js";
import {
  EXEC_CONTEXT_TAG,
  TARGET_PRINCIPAL_ID,
  basePluginConfig,
  createMockApi,
  makeTempDir,
  seedExecutionSignals,
  seedPolicyOverrideSignal,
  startV2UploadServer,
  writeToolMap,
} from "../testing/helpers.js";

test("default plugin path is local-only and computes authorize from local receipts", async () => {
  const tmpDir = makeTempDir();
  const toolMapPath = path.join(tmpDir, "tool-map.json");
  const receiptOutDir = path.join(tmpDir, "receipts");
  const trustStorePath = path.join(tmpDir, "trust-store.sqlite");
  writeToolMap(toolMapPath);
  seedExecutionSignals({ trustStorePath, count: 3 });

  const pluginConfig = basePluginConfig({
    toolMapPath,
    receiptOutDir,
    trustStorePath,
  });

  const { api, hooks } = createMockApi({
    rootDir: tmpDir,
    pluginConfig,
  });

  registerGateProofOpenClawPlugin(api);

  const beforeHook = hooks.get("before_tool_call");
  const afterHook = hooks.get("after_tool_call");
  const persistHook = hooks.get("tool_result_persist");
  assert.ok(beforeHook);
  assert.ok(afterHook);
  assert.ok(persistHook);

  const ctx = {
    sessionKey: "session-default-local-1",
    agentId: "0xagent",
    toolName: "exec",
  };

  const beforeResult = await beforeHook(
    { toolName: "exec", params: { command: "echo default-mode" } },
    ctx,
  );
  assert.equal(beforeResult, undefined);

  await afterHook(
    {
      toolName: "exec",
      params: { command: "echo default-mode" },
      result: { stdout: "default-mode", metrics: { latencyMs: 123, costUsd: 0.01, retries: 0 } },
    },
    ctx,
  );

  const persistResult = persistHook(
    {
      toolName: "exec",
      message: { role: "tool", content: "default-mode" },
    },
    ctx,
  );
  assert.equal(persistResult.message.metadata.gateproof.decision, "allow");
  assert.equal(persistResult.message.metadata.gateproof.contextTag, EXEC_CONTEXT_TAG);
  assert.equal(persistResult.message.metadata.gateproof.sharingMode, "local_only");

  const receiptFiles = fs.readdirSync(receiptOutDir);
  assert.equal(receiptFiles.length, 1);

  const db = new DatabaseSync(trustStorePath);
  const row = db
    .prepare("SELECT decision, outcome_status, context_tag, sharing_mode FROM receipts LIMIT 1")
    .get();
  assert.equal(row.decision, "allow");
  assert.equal(row.outcome_status, "success");
  assert.equal(row.context_tag, EXEC_CONTEXT_TAG);
  assert.equal(row.sharing_mode, "local_only");
  db.close();
});

test("explicit authorize and why actions return local v2 responses", async () => {
  const tmpDir = makeTempDir();
  const toolMapPath = path.join(tmpDir, "tool-map.json");
  const trustStorePath = path.join(tmpDir, "trust-store.sqlite");
  writeToolMap(toolMapPath);
  seedExecutionSignals({ trustStorePath, count: 3 });

  const { api, hooks } = createMockApi({
    rootDir: tmpDir,
    pluginConfig: basePluginConfig({
      toolMapPath,
      trustStorePath,
    }),
  });
  registerGateProofOpenClawPlugin(api);

  const beforeHook = hooks.get("before_tool_call");
  assert.ok(beforeHook);

  const authorizeResult = await beforeHook(
    {
      toolName: "exec",
      params: {},
      gateproofAuthorizeAction: {
        targetPrincipalId: TARGET_PRINCIPAL_ID,
        contextTag: EXEC_CONTEXT_TAG,
      },
    },
    { sessionKey: "session-authorize", toolName: "exec", agentId: "0xagent" },
  );
  assert.equal(authorizeResult.block, true);
  assert.equal(authorizeResult.gateproofAuthorize.type, "gateproof.authorizeResult.v2");
  assert.equal(authorizeResult.gateproofAuthorize.authorizeDecision, "ALLOW");

  const whyResult = await beforeHook(
    {
      toolName: "exec",
      params: {},
      gateproofWhyAction: {
        targetPrincipalId: TARGET_PRINCIPAL_ID,
        contextTag: EXEC_CONTEXT_TAG,
      },
    },
    { sessionKey: "session-why", toolName: "exec", agentId: "0xagent" },
  );
  assert.equal(whyResult.block, true);
  assert.equal(whyResult.gateproofWhy.type, "gateproof.whyResult.v2");
  assert.equal(Array.isArray(whyResult.gateproofWhy.why), true);
  assert.equal(whyResult.gateproofWhy.why.length > 0, true);
});

test("authorize action supports view fallback and grant policy metadata", async () => {
  const tmpDir = makeTempDir();
  const toolMapPath = path.join(tmpDir, "tool-map.json");
  const trustStorePath = path.join(tmpDir, "trust-store.sqlite");
  writeToolMap(toolMapPath);
  seedExecutionSignals({ trustStorePath, count: 3 });

  const { api, hooks } = createMockApi({
    rootDir: tmpDir,
    pluginConfig: basePluginConfig({
      toolMapPath,
      trustStorePath,
    }),
  });
  registerGateProofOpenClawPlugin(api);

  const beforeHook = hooks.get("before_tool_call");
  assert.ok(beforeHook);

  const fallbackAuthorize = await beforeHook(
    {
      toolName: "exec",
      params: {},
      gateproofAuthorizeAction: {
        targetPrincipalId: TARGET_PRINCIPAL_ID,
        contextTag: EXEC_CONTEXT_TAG,
        action: {
          actionType: "payment",
          amountUsd: 45,
          scope: {
            repo: "example/repo",
            branch: "main",
          },
        },
        policy: {
          view: "tenant:acme",
          fallbackBehavior: "allow_local_fallback",
          grantTtlSeconds: 300,
          amountCapUsd: 50,
          scope: {
            repo: "example/repo",
            branch: "main",
          },
        },
      },
    },
    { sessionKey: "session-authorize-fallback", toolName: "exec", agentId: "0xagent" },
  );
  assert.equal(fallbackAuthorize.block, true);
  assert.equal(fallbackAuthorize.gateproofAuthorize.authorizeDecision, "ALLOW");
  assert.equal(fallbackAuthorize.gateproofAuthorize.view, "local");
  assert.equal(fallbackAuthorize.gateproofAuthorize.requestedView, "tenant:acme");
  assert.equal(fallbackAuthorize.gateproofAuthorize.fallbackUsed, true);
  assert.equal(fallbackAuthorize.gateproofAuthorize.action.amountUsd, 45);
  assert.equal(fallbackAuthorize.gateproofAuthorize.grant.ttlSeconds, 300);
  assert.equal(fallbackAuthorize.gateproofAuthorize.grant.amountCapUsd, 50);
  assert.equal(fallbackAuthorize.gateproofAuthorize.grant.scope.repo, "example/repo");
  assert.match(fallbackAuthorize.gateproofAuthorize.why[0], /fell back to local view/);

  const exactViewAuthorize = await beforeHook(
    {
      toolName: "exec",
      params: {},
      gateproofAuthorizeAction: {
        targetPrincipalId: TARGET_PRINCIPAL_ID,
        contextTag: EXEC_CONTEXT_TAG,
        view: "tenant:acme",
        fallbackBehavior: "require_exact_view",
      },
    },
    { sessionKey: "session-authorize-exact-view", toolName: "exec", agentId: "0xagent" },
  );
  assert.equal(exactViewAuthorize.block, true);
  assert.equal(exactViewAuthorize.gateproofAuthorize.authorizeDecision, "ESCALATE");
  assert.equal(exactViewAuthorize.gateproofAuthorize.view, "tenant:acme");
  assert.equal(exactViewAuthorize.gateproofAuthorize.source, "unavailable");
  assert.match(exactViewAuthorize.gateproofAuthorize.why[0], /unavailable in the local-only plugin runtime/);
});

test("rank action orders candidates from local evidence", async () => {
  const tmpDir = makeTempDir();
  const toolMapPath = path.join(tmpDir, "tool-map.json");
  const trustStorePath = path.join(tmpDir, "trust-store.sqlite");
  writeToolMap(toolMapPath);
  seedExecutionSignals({ trustStorePath, targetPrincipalId: "0xcandidate-1", count: 3 });
  seedExecutionSignals({ trustStorePath, targetPrincipalId: "0xcandidate-2", count: 1 });

  const { api, hooks } = createMockApi({
    rootDir: tmpDir,
    pluginConfig: basePluginConfig({
      toolMapPath,
      trustStorePath,
    }),
  });
  registerGateProofOpenClawPlugin(api);

  const beforeHook = hooks.get("before_tool_call");
  assert.ok(beforeHook);

  const rankResult = await beforeHook(
    {
      toolName: "exec",
      params: {},
      gateproofRankAction: {
        contextTag: EXEC_CONTEXT_TAG,
        targets: [
          { targetPrincipalId: "0xcandidate-2" },
          { targetPrincipalId: "0xcandidate-1" },
        ],
      },
    },
    { sessionKey: "session-rank", toolName: "exec", agentId: "0xagent" },
  );

  assert.equal(rankResult.block, true);
  assert.equal(rankResult.gateproofRank.type, "gateproof.rankResult.v2");
  assert.deepEqual(
    rankResult.gateproofRank.candidates.map((candidate) => candidate.targetId),
    ["0xcandidate-1", "0xcandidate-2"],
  );
});

test("authorize action enforces requested action scope and amount against policy caps", async () => {
  const tmpDir = makeTempDir();
  const toolMapPath = path.join(tmpDir, "tool-map.json");
  const trustStorePath = path.join(tmpDir, "trust-store.sqlite");
  writeToolMap(toolMapPath);
  seedExecutionSignals({ trustStorePath, count: 3 });

  const { api, hooks } = createMockApi({
    rootDir: tmpDir,
    pluginConfig: basePluginConfig({
      toolMapPath,
      trustStorePath,
    }),
  });
  registerGateProofOpenClawPlugin(api);

  const beforeHook = hooks.get("before_tool_call");
  assert.ok(beforeHook);

  const missingAction = await beforeHook(
    {
      toolName: "exec",
      params: {},
      gateproofAuthorizeAction: {
        targetPrincipalId: TARGET_PRINCIPAL_ID,
        contextTag: EXEC_CONTEXT_TAG,
        policy: {
          amountCapUsd: 50,
          scope: {
            repo: "example/repo",
            branch: "main",
          },
        },
      },
    },
    { sessionKey: "session-authorize-missing-action", toolName: "exec", agentId: "0xagent" },
  );
  assert.equal(missingAction.block, true);
  assert.equal(missingAction.gateproofAuthorize.authorizeDecision, "ESCALATE");
  assert.match(missingAction.gateproofAuthorize.why[0], /requires requested action/);

  const deniedAction = await beforeHook(
    {
      toolName: "exec",
      params: {},
      gateproofAuthorizeAction: {
        targetPrincipalId: TARGET_PRINCIPAL_ID,
        contextTag: EXEC_CONTEXT_TAG,
        action: {
          actionType: "payment",
          amountUsd: 75,
          scope: {
            repo: "example/repo",
            branch: "dev",
          },
        },
        policy: {
          amountCapUsd: 50,
          scope: {
            repo: "example/repo",
            branch: "main",
          },
        },
      },
    },
    { sessionKey: "session-authorize-denied-action", toolName: "exec", agentId: "0xagent" },
  );
  assert.equal(deniedAction.block, true);
  assert.equal(deniedAction.gateproofAuthorize.authorizeDecision, "DENY");
  assert.equal(deniedAction.gateproofAuthorize.action.amountUsd, 75);
  assert.match(deniedAction.gateproofAuthorize.why[0], /Requested amount/);
});

test("rank action supports fastest acceptable provider objective", async () => {
  const tmpDir = makeTempDir();
  const toolMapPath = path.join(tmpDir, "tool-map.json");
  const trustStorePath = path.join(tmpDir, "trust-store.sqlite");
  writeToolMap(toolMapPath);
  seedExecutionSignals({
    trustStorePath,
    targetPrincipalId: "0xfast-candidate",
    count: 2,
    latencyMs: 120,
    qualityScore: 86,
  });
  seedExecutionSignals({
    trustStorePath,
    targetPrincipalId: "0xslow-candidate",
    count: 2,
    latencyMs: 750,
    qualityScore: 94,
  });

  const { api, hooks } = createMockApi({
    rootDir: tmpDir,
    pluginConfig: basePluginConfig({
      toolMapPath,
      trustStorePath,
    }),
  });
  registerGateProofOpenClawPlugin(api);

  const beforeHook = hooks.get("before_tool_call");
  assert.ok(beforeHook);

  const rankResult = await beforeHook(
    {
      toolName: "exec",
      params: {},
      gateproofRankAction: {
        contextTag: EXEC_CONTEXT_TAG,
        policy: {
          objective: "fastest_acceptable_provider",
        },
        targets: [
          { targetPrincipalId: "0xslow-candidate" },
          { targetPrincipalId: "0xfast-candidate" },
        ],
      },
    },
    { sessionKey: "session-rank-fastest", toolName: "exec", agentId: "0xagent" },
  );

  assert.equal(rankResult.block, true);
  assert.equal(rankResult.gateproofRank.objective, "fastest_acceptable_provider");
  assert.deepEqual(
    rankResult.gateproofRank.candidates.map((candidate) => candidate.targetId),
    ["0xfast-candidate", "0xslow-candidate"],
  );
  assert.equal(
    rankResult.gateproofRank.candidates[0].metrics.averageLatencyMs <
      rankResult.gateproofRank.candidates[1].metrics.averageLatencyMs,
    true,
  );
});

test("sharing=aggregate enqueues uploads and flushes asynchronously to v2 endpoints", async () => {
  const tmpDir = makeTempDir();
  const toolMapPath = path.join(tmpDir, "tool-map.json");
  const receiptOutDir = path.join(tmpDir, "receipts");
  const trustStorePath = path.join(tmpDir, "trust-store.sqlite");
  writeToolMap(toolMapPath);
  seedExecutionSignals({ trustStorePath, count: 3 });
  const server = await startV2UploadServer();

  const { api, hooks } = createMockApi({
    rootDir: tmpDir,
    pluginConfig: basePluginConfig({
      apiBaseUrl: server.apiBaseUrl,
      toolMapPath,
      receiptOutDir,
      trustStorePath,
      sharing: {
        mode: "aggregate",
        workspaceId: "acme-dev",
      },
    }),
  });
  registerGateProofOpenClawPlugin(api);

  const beforeHook = hooks.get("before_tool_call");
  const afterHook = hooks.get("after_tool_call");
  assert.ok(beforeHook);
  assert.ok(afterHook);

  const ctx = {
    sessionKey: "session-share-aggregate",
    agentId: "0xagent",
    toolName: "exec",
  };
  assert.equal(
    await beforeHook({ toolName: "exec", params: { command: "echo share" } }, ctx),
    undefined,
  );
  await afterHook(
    {
      toolName: "exec",
      params: { command: "echo share" },
      result: { stdout: "share" },
    },
    ctx,
  );

  await new Promise((resolve) => setTimeout(resolve, 100));

  assert.equal(server.requests.some((request) => request.path === "/v2/aggregates"), true);
  await server.close();
});

test("sharing controls expose preview and queue status", async () => {
  const tmpDir = makeTempDir();
  const toolMapPath = path.join(tmpDir, "tool-map.json");
  const trustStorePath = path.join(tmpDir, "trust-store.sqlite");
  writeToolMap(toolMapPath);
  seedExecutionSignals({
    trustStorePath,
    targetPrincipalId: "",
    targetRef: "https://Example.com/preview-agent/",
    count: 3,
  });

  const { api, hooks } = createMockApi({
    rootDir: tmpDir,
    pluginConfig: basePluginConfig({
      toolMapPath,
      trustStorePath,
      sharing: {
        mode: "aggregate",
        contextAllowlist: [EXEC_CONTEXT_TAG],
        redactions: ["request_body", "response_body", "target_ref"],
      },
      targetPrincipalId: "",
    }),
  });
  registerGateProofOpenClawPlugin(api);

  const beforeHook = hooks.get("before_tool_call");
  const afterHook = hooks.get("after_tool_call");
  assert.ok(beforeHook);
  assert.ok(afterHook);

  const ctx = {
    sessionKey: "session-preview",
    targetRef: "https://Example.com/preview-agent/",
    toolName: "exec",
  };
  await beforeHook({ toolName: "exec", params: { command: "echo preview" } }, ctx);
  await afterHook(
    {
      toolName: "exec",
      params: { command: "echo preview" },
      result: { stdout: "preview" },
    },
    ctx,
  );

  const status = await beforeHook(
    {
      toolName: "exec",
      params: {},
      gateproofUploadAction: {
        action: "status",
      },
    },
    { sessionKey: "session-upload-status", toolName: "exec", agentId: "0xagent" },
  );
  assert.equal(status.block, true);
  assert.equal(status.gateproofUpload.queue.length > 0, true);

  const preview = await beforeHook(
    {
      toolName: "exec",
      params: {},
      gateproofUploadAction: {
        action: "preview",
        targetRef: "https://example.com/preview-agent",
        contextTag: EXEC_CONTEXT_TAG,
      },
    },
    { sessionKey: "session-upload-preview", toolName: "exec", agentId: "0xagent" },
  );
  assert.equal(preview.block, true);
  assert.equal(preview.gateproofUpload.type, "gateproof.uploadPreview.v2");
  assert.equal(preview.gateproofUpload.preview.schemaVersion, "gateproof-aggregate-v2");
  assert.equal(preview.gateproofUpload.preview.sharing.mode, "aggregate");
  assert.equal(preview.gateproofUpload.preview.sharing.redacted, true);
  assert.match(preview.gateproofUpload.preview.target.targetRef, /^sha256:[0-9a-f]{64}$/);
});

test("identity link action merges prior soft-ref evidence into the verified target view", async () => {
  const tmpDir = makeTempDir();
  const toolMapPath = path.join(tmpDir, "tool-map.json");
  const trustStorePath = path.join(tmpDir, "trust-store.sqlite");
  const targetRef = "https://Example.com/linked-agent/";
  const targetPrincipalId = "did:key:z6MkVerifiedLinkedAgent";
  writeToolMap(toolMapPath);
  seedExecutionSignals({
    trustStorePath,
    targetPrincipalId: "",
    targetRef,
    count: 3,
  });

  const { api, hooks } = createMockApi({
    rootDir: tmpDir,
    pluginConfig: basePluginConfig({
      toolMapPath,
      trustStorePath,
      targetPrincipalId: "",
    }),
  });
  registerGateProofOpenClawPlugin(api);

  const beforeHook = hooks.get("before_tool_call");
  assert.ok(beforeHook);

  const linkResult = await beforeHook(
    {
      toolName: "exec",
      params: {},
      gateproofIdentityAction: {
        action: "link",
        targetPrincipalId,
        targetRef,
        linkProof: {
          type: "endpoint_assertion",
          source: "integration-test",
        },
      },
    },
    { sessionKey: "session-identity-link", toolName: "exec", agentId: "0xagent" },
  );
  assert.equal(linkResult.block, true);
  assert.equal(linkResult.gateproofIdentity.type, "gateproof.identityLinkResult.v2");
  assert.equal(linkResult.gateproofIdentity.target.targetId, targetPrincipalId);
  assert.equal(linkResult.gateproofIdentity.aliases.length >= 2, true);

  const authorizeResult = await beforeHook(
    {
      toolName: "exec",
      params: {},
      gateproofAuthorizeAction: {
        targetRef,
        contextTag: EXEC_CONTEXT_TAG,
      },
    },
    { sessionKey: "session-identity-authorize", toolName: "exec", agentId: "0xagent" },
  );
  assert.equal(authorizeResult.block, true);
  assert.equal(authorizeResult.gateproofAuthorize.authorizeDecision, "ALLOW");
  assert.equal(authorizeResult.gateproofAuthorize.target.targetId, targetPrincipalId);
  assert.equal(authorizeResult.gateproofAuthorize.target.targetRef, "https://example.com/linked-agent");
});

test("receipt invalidation removes the receipt from active local evidence", async () => {
  const tmpDir = makeTempDir();
  const toolMapPath = path.join(tmpDir, "tool-map.json");
  const trustStorePath = path.join(tmpDir, "trust-store.sqlite");
  writeToolMap(toolMapPath);
  seedExecutionSignals({ trustStorePath, count: 1 });

  const { api, hooks } = createMockApi({
    rootDir: tmpDir,
    pluginConfig: basePluginConfig({
      toolMapPath,
      trustStorePath,
    }),
  });
  registerGateProofOpenClawPlugin(api);

  const beforeHook = hooks.get("before_tool_call");
  assert.ok(beforeHook);

  const db = new DatabaseSync(trustStorePath);
  const receiptRow = db
    .prepare("SELECT receipt_id FROM receipts ORDER BY created_at_u64 DESC LIMIT 1")
    .get();
  db.close();

  const receiptStatusBefore = await beforeHook(
    {
      toolName: "exec",
      params: {},
      gateproofReceiptAction: {
        action: "get",
        receiptId: receiptRow.receipt_id,
      },
    },
    { sessionKey: "session-receipt-status-before", toolName: "exec", agentId: "0xagent" },
  );
  assert.equal(receiptStatusBefore.block, true);
  assert.equal(receiptStatusBefore.gateproofReceipt.active, true);

  const invalidationResult = await beforeHook(
    {
      toolName: "exec",
      params: {},
      gateproofReceiptAction: {
        action: "invalidate",
        receiptId: receiptRow.receipt_id,
        reason: "manual_correction",
      },
    },
    { sessionKey: "session-receipt-invalidate", toolName: "exec", agentId: "0xagent" },
  );
  assert.equal(invalidationResult.block, true);
  assert.equal(invalidationResult.gateproofReceipt.alreadyInvalidated, false);
  assert.equal(
    invalidationResult.gateproofReceipt.invalidation.schemaVersion,
    "gateproof-receipt-invalidation-v2",
  );

  const receiptStatusAfter = await beforeHook(
    {
      toolName: "exec",
      params: {},
      gateproofReceiptAction: {
        action: "get",
        receiptId: receiptRow.receipt_id,
      },
    },
    { sessionKey: "session-receipt-status-after", toolName: "exec", agentId: "0xagent" },
  );
  assert.equal(receiptStatusAfter.block, true);
  assert.equal(receiptStatusAfter.gateproofReceipt.active, false);

  const authorizeResult = await beforeHook(
    {
      toolName: "exec",
      params: {},
      gateproofAuthorizeAction: {
        targetPrincipalId: TARGET_PRINCIPAL_ID,
        contextTag: EXEC_CONTEXT_TAG,
      },
    },
    { sessionKey: "session-authorize-after-invalidation", toolName: "exec", agentId: "0xagent" },
  );
  assert.equal(authorizeResult.block, true);
  assert.equal(authorizeResult.gateproofAuthorize.authorizeDecision, "DENY");
});

test("receipt invalidation is uploaded in receipt-sharing mode", async () => {
  const tmpDir = makeTempDir();
  const toolMapPath = path.join(tmpDir, "tool-map.json");
  const trustStorePath = path.join(tmpDir, "trust-store.sqlite");
  writeToolMap(toolMapPath);
  seedExecutionSignals({ trustStorePath, count: 1 });
  const server = await startV2UploadServer();

  const { api, hooks } = createMockApi({
    rootDir: tmpDir,
    pluginConfig: basePluginConfig({
      apiBaseUrl: server.apiBaseUrl,
      toolMapPath,
      trustStorePath,
      sharing: {
        mode: "receipt",
      },
    }),
  });
  registerGateProofOpenClawPlugin(api);

  const beforeHook = hooks.get("before_tool_call");
  assert.ok(beforeHook);

  const db = new DatabaseSync(trustStorePath);
  const receiptRow = db
    .prepare("SELECT receipt_id FROM receipts ORDER BY created_at_u64 DESC LIMIT 1")
    .get();
  db.close();

  const invalidationResult = await beforeHook(
    {
      toolName: "exec",
      params: {},
      gateproofReceiptAction: {
        action: "invalidate",
        receiptId: receiptRow.receipt_id,
        reason: "manual_correction",
      },
    },
    { sessionKey: "session-invalidation-upload", toolName: "exec", agentId: "0xagent" },
  );
  assert.equal(invalidationResult.block, true);

  await new Promise((resolve) => setTimeout(resolve, 100));

  const invalidationRequest = server.requests.find((request) => request.path === "/v2/receipt-invalidations");
  assert.ok(invalidationRequest);
  assert.equal(Array.isArray(invalidationRequest.payload.invalidations), true);
  assert.equal(invalidationRequest.payload.invalidations[0].schemaVersion, "gateproof-receipt-invalidation-v2");

  await server.close();
});

test("direct deny override still blocks normal execution", async () => {
  const tmpDir = makeTempDir();
  const toolMapPath = path.join(tmpDir, "tool-map.json");
  const trustStorePath = path.join(tmpDir, "trust-store.sqlite");
  writeToolMap(toolMapPath);
  seedPolicyOverrideSignal({
    trustStorePath,
    action: "block",
  });

  const { api, hooks } = createMockApi({
    rootDir: tmpDir,
    pluginConfig: basePluginConfig({
      toolMapPath,
      trustStorePath,
    }),
  });
  registerGateProofOpenClawPlugin(api);

  const beforeResult = await hooks.get("before_tool_call")(
    { toolName: "exec", params: { command: "echo blocked" } },
    { sessionKey: "session-blocked", agentId: "0xagent", toolName: "exec" },
  );
  assert.equal(beforeResult.block, true);
  assert.match(beforeResult.blockReason, /GateProof DENY/);
});

test("missing config keeps plugin inactive instead of throwing", () => {
  const tmpDir = makeTempDir();
  const { api, hooks, logs } = createMockApi({
    rootDir: tmpDir,
    pluginConfig: {},
  });

  assert.doesNotThrow(() => {
    registerGateProofOpenClawPlugin(api);
  });

  assert.equal(hooks.size, 0);
  assert.ok(logs.warn.some((message) => message.includes("plugin is inactive")));
});
