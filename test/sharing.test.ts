import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import path from "node:path";

import registerGateProofOpenClawPlugin from "../index.js";
import { buildReceiptSigner, canonicalizeJson } from "../src/emitter-identity.js";
import { buildLocalInteractionReceipt } from "../src/local-receipt.js";
import { buildSharedReceiptPreview } from "../src/sharing.js";
import { openTrustStore } from "../src/store.js";
import {
  DECIDER_PRINCIPAL_ID,
  EXEC_CONTEXT_TAG,
  TARGET_PRINCIPAL_ID,
  basePluginConfig,
  createMockApi,
  makeTempDir,
  seedExecutionSignals,
  startV2UploadServer,
  writeToolMap,
} from "../testing/helpers.js";

test("receipt-sharing uploads exact signed receipts when no signature-breaking redaction is requested", async () => {
  const tmpDir = makeTempDir();
  const toolMapPath = path.join(tmpDir, "tool-map.json");
  const trustStorePath = path.join(tmpDir, "trust-store.sqlite");
  writeToolMap(toolMapPath);
  seedExecutionSignals({ trustStorePath, count: 3 });
  const server = await startV2UploadServer();

  try {
    const { api, hooks } = createMockApi({
      rootDir: tmpDir,
      pluginConfig: basePluginConfig({
        apiBaseUrl: server.apiBaseUrl,
        toolMapPath,
        trustStorePath,
        sharing: {
          mode: "receipt",
          contextAllowlist: [EXEC_CONTEXT_TAG],
          redactions: ["request_body", "response_body"],
        },
      }),
    });
    registerGateProofOpenClawPlugin(api);

    const beforeHook = hooks.get("before_tool_call");
    const afterHook = hooks.get("after_tool_call");
    assert.ok(beforeHook);
    assert.ok(afterHook);

    const ctx = {
      sessionKey: "session-receipt-share",
      agentId: "0xagent",
      toolName: "exec",
    };
    const beforeResult = await beforeHook({ toolName: "exec", params: { command: "echo receipt-share" } }, ctx);
    assert.equal(beforeResult, undefined);

    await afterHook(
      {
        toolName: "exec",
        params: { command: "echo receipt-share" },
        result: { stdout: "receipt-share" },
      },
      ctx,
    );

    await new Promise((resolve) => setTimeout(resolve, 100));

    const receiptRequest = server.requests.find((request) => request.path === "/v2/receipts");
    assert.ok(receiptRequest);
    assert.equal(Array.isArray(receiptRequest.payload.receipts), true);
    assert.equal(receiptRequest.payload.receipts[0].schemaVersion, "gateproof-receipt-v2");
    assert.equal(receiptRequest.payload.receipts[0].sharing.mode, "receipt");

    const trustStore = openTrustStore(trustStorePath);
    try {
      const storedReceipt = trustStore.getLatestReceipt({
        targetKey: TARGET_PRINCIPAL_ID,
        contextTag: EXEC_CONTEXT_TAG,
      });
      assert.ok(storedReceipt);
      assert.deepEqual(receiptRequest.payload.receipts[0], storedReceipt.receipt);
    } finally {
      trustStore.close();
    }

    const signer = buildReceiptSigner({
      decider: DECIDER_PRINCIPAL_ID,
      trustStorePath,
    });
    const uploadedReceipt = structuredClone(receiptRequest.payload.receipts[0]);
    const uploadedSignature = Buffer.from(uploadedReceipt.signature.signature, "base64");
    delete uploadedReceipt.signature;
    assert.equal(
      crypto.verify(
        null,
        Buffer.from(canonicalizeJson(uploadedReceipt)),
        crypto.createPublicKey(signer.privateKey),
        uploadedSignature,
      ),
      true,
    );
  } finally {
    await server.close();
  }
});

test("receipt-sharing preview preserves exact signed payloads and fails closed on sharing metadata mismatches", () => {
  const tmpDir = makeTempDir();
  const receipt = buildLocalInteractionReceipt({
    config: {
      decider: DECIDER_PRINCIPAL_ID,
      trustStorePath: path.join(tmpDir, "trust-store.sqlite"),
      receiptV2SignerSeedHex: "11".repeat(32),
    },
    decision: "allow",
    mapping: {
      contextTag: EXEC_CONTEXT_TAG,
      capability: "code-exec",
      taskType: "command_execution",
      riskTier: "high",
    },
    targetIdentity: {
      targetRef: "https://example.com/receipt-preview",
      targetKey: "sha256:preview",
      verificationState: "self_asserted",
      explicitLink: false,
    },
    toolName: "exec",
    params: { command: "echo preview" },
    result: { stdout: "preview" },
    sharingPolicy: {
      mode: "local_only",
      redactions: ["request_body", "response_body"],
    },
  });

  const preview = buildSharedReceiptPreview(receipt, {
    mode: "receipt",
    redactions: ["request_body", "response_body"],
  });
  assert.equal(preview.shareable, false);
  assert.equal(preview.payload, null);
  assert.match(preview.warnings[0], /sharing\.mode=local_only/i);
});

test("receipt-sharing preview reports unshareable when target_ref redaction would invalidate the signature", async () => {
  const tmpDir = makeTempDir();
  const toolMapPath = path.join(tmpDir, "tool-map.json");
  const trustStorePath = path.join(tmpDir, "trust-store.sqlite");
  const targetRef = "https://Example.com/preview-agent/";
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
      sharing: {
        mode: "receipt",
        contextAllowlist: [EXEC_CONTEXT_TAG],
        redactions: ["request_body", "response_body", "target_ref"],
      },
    }),
  });
  registerGateProofOpenClawPlugin(api);

  const beforeHook = hooks.get("before_tool_call");
  const afterHook = hooks.get("after_tool_call");
  assert.ok(beforeHook);
  assert.ok(afterHook);

  const ctx = {
    sessionKey: "session-unshareable-preview",
    targetRef,
    toolName: "exec",
  };
  const beforeResult = await beforeHook({ toolName: "exec", params: { command: "echo preview" } }, ctx);
  assert.equal(beforeResult, undefined);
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
    { sessionKey: "session-unshareable-status", toolName: "exec", agentId: "0xagent" },
  );
  assert.equal(status.block, true);
  assert.equal(status.gateproofUpload.queue.length, 0);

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
    { sessionKey: "session-unshareable-preview-check", toolName: "exec", agentId: "0xagent" },
  );
  assert.equal(preview.block, true);
  assert.equal(preview.gateproofUpload.type, "gateproof.uploadPreview.v2");
  assert.equal(preview.gateproofUpload.preview.shareable, false);
  assert.equal(preview.gateproofUpload.preview.payload, null);
  assert.match(preview.gateproofUpload.preview.warnings[0], /target_ref redaction is incompatible with signed receipt sharing/i);
});

test("upload preview fails closed when current sharing policy would not upload the context", async () => {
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

  const preview = await beforeHook(
    {
      toolName: "exec",
      params: {},
      gateproofUploadAction: {
        action: "preview",
        targetId: TARGET_PRINCIPAL_ID,
        contextTag: EXEC_CONTEXT_TAG,
      },
    },
    { sessionKey: "session-local-only-preview", toolName: "exec", agentId: "0xagent" },
  );
  assert.equal(preview.block, true);
  assert.equal(preview.gateproofUpload.type, "gateproof.uploadPreview.v2");
  assert.equal(preview.gateproofUpload.preview.shareable, false);
  assert.equal(preview.gateproofUpload.preview.payload, null);
  assert.match(preview.gateproofUpload.preview.warnings[0], /sharing mode is local_only/i);
});
