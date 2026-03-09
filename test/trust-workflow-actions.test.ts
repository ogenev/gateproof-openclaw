import test from "node:test";
import assert from "node:assert/strict";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";

import registerGateProofOpenClawPlugin from "../index.js";
import {
  DECIDER_PRINCIPAL_ID,
  EXEC_CONTEXT_TAG,
  TARGET_PRINCIPAL_ID,
  basePluginConfig,
  createMockApi,
  makeTempDir,
  seedExecutionSignals,
  writeToolMap,
} from "../testing/helpers.js";

function trustActionEvent(payload) {
  return {
    toolName: "exec",
    params: {},
    gateproofTrustAction: payload,
  };
}

function createPlugin({ tmpDir, trustStorePath, trustCircles, trustWorkflows }) {
  const toolMapPath = path.join(tmpDir, "tool-map.json");
  writeToolMap(toolMapPath);
  const { api, hooks } = createMockApi({
    rootDir: tmpDir,
    pluginConfig: basePluginConfig({
      toolMapPath,
      trustStorePath,
      trustCircles,
      trustWorkflows,
    }),
  });
  registerGateProofOpenClawPlugin(api);
  return hooks;
}

test("trust workflow trust action requires confirm and writes a policy override receipt", async () => {
  const tmpDir = makeTempDir();
  const trustStorePath = path.join(tmpDir, "trust-store.sqlite");
  const hooks = createPlugin({ tmpDir, trustStorePath });
  const beforeHook = hooks.get("before_tool_call");
  assert.ok(beforeHook);

  const promptResult = await beforeHook(
    trustActionEvent({
      action: "trust",
      targetPrincipalId: TARGET_PRINCIPAL_ID,
      contextTag: EXEC_CONTEXT_TAG,
      riskTier: "high",
    }),
    { sessionKey: "session-workflow-trust", toolName: "exec", agentId: "0xagent" },
  );
  assert.equal(promptResult.block, true);
  assert.equal(promptResult.gateproofTrustWorkflow.type, "gateproof.trustWorkflow.prompt.v2");

  const ticket = promptResult.gateproofTrustWorkflow.ticket;
  const confirmResult = await beforeHook(
    trustActionEvent({
      action: "confirm",
      ticket,
    }),
    { sessionKey: "session-workflow-trust-confirm", toolName: "exec", agentId: "0xagent" },
  );
  assert.equal(confirmResult.block, true);
  assert.equal(confirmResult.gateproofTrustWorkflow.type, "gateproof.trustWorkflow.result.v2");
  assert.equal(confirmResult.gateproofTrustWorkflow.applied, true);

  const db = new DatabaseSync(trustStorePath);
  const signal = db
    .prepare(
      `
        SELECT decision, signal_kind
        FROM normalized_signals
        WHERE target_key = ?
        ORDER BY observed_at_u64 DESC
        LIMIT 1
      `,
    )
    .get(TARGET_PRINCIPAL_ID);
  assert.equal(signal.decision, "allow");
  assert.equal(signal.signal_kind, "policy_override");
  db.close();
});

test("trust workflow endorse action adds a trusted emitter after confirmation", async () => {
  const tmpDir = makeTempDir();
  const trustStorePath = path.join(tmpDir, "trust-store.sqlite");
  const hooks = createPlugin({ tmpDir, trustStorePath });
  const beforeHook = hooks.get("before_tool_call");
  assert.ok(beforeHook);

  const promptResult = await beforeHook(
    trustActionEvent({
      action: "endorse",
      emitterPrincipalId: "0xcontact-workflow",
      trustCircle: "myContacts",
    }),
    { sessionKey: "session-workflow-endorse", toolName: "exec", agentId: "0xagent" },
  );
  const ticket = promptResult.gateproofTrustWorkflow.ticket;
  const confirmResult = await beforeHook(
    trustActionEvent({
      action: "confirm",
      ticket,
    }),
    { sessionKey: "session-workflow-endorse-confirm", toolName: "exec", agentId: "0xagent" },
  );

  assert.equal(confirmResult.gateproofTrustWorkflow.applied, true);

  const db = new DatabaseSync(trustStorePath);
  const row = db
    .prepare("SELECT principal_id, trust_circle FROM trusted_emitters WHERE principal_id = ? LIMIT 1")
    .get("0xcontact-workflow");
  assert.equal(row.principal_id, "0xcontact-workflow");
  assert.equal(row.trust_circle, "myContacts");
  db.close();
});

test("trust workflow status returns local authorize state and trusted emitters", async () => {
  const tmpDir = makeTempDir();
  const trustStorePath = path.join(tmpDir, "trust-store.sqlite");
  seedExecutionSignals({
    trustStorePath,
    emitterPrincipalId: DECIDER_PRINCIPAL_ID,
    count: 3,
  });
  const hooks = createPlugin({
    tmpDir,
    trustStorePath,
    trustCircles: {
      default: "myContacts",
      endorsers: {
        myContacts: ["0xtrusted-contact"],
      },
    },
  });
  const beforeHook = hooks.get("before_tool_call");
  assert.ok(beforeHook);

  const statusResult = await beforeHook(
    trustActionEvent({
      action: "status",
      targetPrincipalId: TARGET_PRINCIPAL_ID,
      contextTag: EXEC_CONTEXT_TAG,
      riskTier: "high",
    }),
    { sessionKey: "session-workflow-status", toolName: "exec", agentId: "0xagent" },
  );

  assert.equal(statusResult.block, true);
  assert.equal(statusResult.gateproofTrustWorkflow.type, "gateproof.trustWorkflow.statusResult.v2");
  assert.equal(statusResult.gateproofTrustWorkflow.authorize.authorizeDecision, "ALLOW");
  assert.equal(statusResult.gateproofTrustWorkflow.trustedEmitters.includes(DECIDER_PRINCIPAL_ID), true);
});

test("trust workflow cancel consumes ticket without applying changes", async () => {
  const tmpDir = makeTempDir();
  const trustStorePath = path.join(tmpDir, "trust-store.sqlite");
  const hooks = createPlugin({ tmpDir, trustStorePath });
  const beforeHook = hooks.get("before_tool_call");
  assert.ok(beforeHook);

  const promptResult = await beforeHook(
    trustActionEvent({
      action: "block",
      targetPrincipalId: TARGET_PRINCIPAL_ID,
      contextTag: EXEC_CONTEXT_TAG,
    }),
    { sessionKey: "session-workflow-block", toolName: "exec", agentId: "0xagent" },
  );
  const ticket = promptResult.gateproofTrustWorkflow.ticket;
  const cancelResult = await beforeHook(
    trustActionEvent({
      action: "cancel",
      ticket,
    }),
    { sessionKey: "session-workflow-cancel", toolName: "exec", agentId: "0xagent" },
  );
  assert.equal(cancelResult.block, true);
  assert.equal(cancelResult.gateproofTrustWorkflow.applied, false);

  const db = new DatabaseSync(trustStorePath);
  const receiptCount = db.prepare("SELECT COUNT(*) AS c FROM receipts").get().c;
  assert.equal(receiptCount, 0);
  db.close();
});
