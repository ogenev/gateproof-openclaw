import test from "node:test";
import assert from "node:assert/strict";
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
  writeToolMap,
} from "../testing/helpers.js";

const ASK_ENDORSER = "0xendorser0000000000000000000000000000000001";

function askActionEvent(ticket, action, extra = {}) {
  return {
    gateproofAskAction: {
      ticket,
      action,
      ...extra,
    },
  };
}

function seedAskDecisionSignal(trustStorePath) {
  seedExecutionSignals({
    trustStorePath,
    emitterPrincipalId: ASK_ENDORSER,
    count: 1,
  });
}

function askModePluginConfig({ toolMapPath, trustStorePath, receiptOutDir }) {
  return basePluginConfig({
    toolMapPath,
    trustStorePath,
    receiptOutDir,
    trustCircles: {
      default: "myContacts",
      endorsers: {
        myContacts: [ASK_ENDORSER],
      },
    },
  });
}

test("ASK allow_once resumes a blocked call without persisting an override", async () => {
  const tmpDir = makeTempDir();
  const toolMapPath = path.join(tmpDir, "tool-map.json");
  const trustStorePath = path.join(tmpDir, "trust-store.sqlite");
  const receiptOutDir = path.join(tmpDir, "receipts");
  writeToolMap(toolMapPath);
  seedAskDecisionSignal(trustStorePath);

  const { api, hooks } = createMockApi({
    rootDir: tmpDir,
    pluginConfig: askModePluginConfig({
      toolMapPath,
      trustStorePath,
      receiptOutDir,
    }),
  });
  registerGateProofOpenClawPlugin(api);

  const beforeHook = hooks.get("before_tool_call");
  const afterHook = hooks.get("after_tool_call");
  assert.ok(beforeHook);
  assert.ok(afterHook);

  const baseEvent = {
    toolName: "exec",
    params: { command: "echo ask-once" },
  };
  const ctx = {
    sessionKey: "session-ask-once",
    agentId: "0xagent",
    toolName: "exec",
  };

  const askResult = await beforeHook(baseEvent, ctx);
  assert.equal(askResult.block, true);
  assert.match(askResult.blockReason, /GateProof ESCALATE/);
  assert.equal(askResult.gateproofAsk.type, "gateproof.askPrompt.v2");
  assert.equal(askResult.gateproofAsk.contextTag, EXEC_CONTEXT_TAG);

  const allowResult = await beforeHook(
    {
      ...baseEvent,
      ...askActionEvent(askResult.gateproofAsk.ticket, "allow_once"),
    },
    ctx,
  );
  assert.equal(allowResult, undefined);

  await afterHook(
    {
      toolName: "exec",
      params: baseEvent.params,
      result: { stdout: "ok" },
    },
    ctx,
  );

  const db = new DatabaseSync(trustStorePath);
  const overrideCount = db
    .prepare("SELECT COUNT(*) AS c FROM normalized_signals WHERE signal_kind = 'policy_override'")
    .get().c;
  assert.equal(overrideCount, 0);

  const receipt = db
    .prepare("SELECT decision, receipt_json FROM receipts ORDER BY created_at_u64 DESC LIMIT 1")
    .get();
  assert.equal(receipt.decision, "ask");
  const receiptJson = JSON.parse(receipt.receipt_json);
  assert.equal(receiptJson.schemaVersion, "gateproof-receipt-v2");
  db.close();
});

test("ASK allow_always writes a policy override signal and future calls allow without prompt", async () => {
  const tmpDir = makeTempDir();
  const toolMapPath = path.join(tmpDir, "tool-map.json");
  const trustStorePath = path.join(tmpDir, "trust-store.sqlite");
  writeToolMap(toolMapPath);
  seedAskDecisionSignal(trustStorePath);

  const { api, hooks } = createMockApi({
    rootDir: tmpDir,
    pluginConfig: askModePluginConfig({
      toolMapPath,
      trustStorePath,
    }),
  });
  registerGateProofOpenClawPlugin(api);

  const beforeHook = hooks.get("before_tool_call");
  assert.ok(beforeHook);

  const event = {
    toolName: "exec",
    params: { command: "echo ask-always" },
  };
  const ctx = {
    sessionKey: "session-ask-always",
    agentId: "0xagent",
    toolName: "exec",
  };

  const askResult = await beforeHook(event, ctx);
  assert.equal(askResult.block, true);
  const resume = await beforeHook(
    {
      ...event,
      ...askActionEvent(askResult.gateproofAsk.ticket, "allow_always"),
    },
    ctx,
  );
  assert.equal(resume, undefined);

  const db = new DatabaseSync(trustStorePath);
  const edge = db
    .prepare(
      `
        SELECT decision, signal_kind, signal_json
        FROM normalized_signals
        WHERE target_key = ?
          AND context_tag = ?
          AND signal_kind = 'policy_override'
        LIMIT 1
      `,
    )
    .get(TARGET_PRINCIPAL_ID, EXEC_CONTEXT_TAG);
  assert.equal(edge.decision, "allow");
  assert.equal(edge.signal_kind, "policy_override");
  const signal = JSON.parse(edge.signal_json);
  assert.equal(signal.details.askAction.action, "allow_always");
  assert.equal(signal.details.askAction.persistedOverride, true);
  db.close();

  const followUp = await beforeHook(event, {
    ...ctx,
    sessionKey: "session-ask-always-2",
  });
  assert.equal(followUp, undefined);
});

test("ASK block writes a deny override signal and enforces DENY", async () => {
  const tmpDir = makeTempDir();
  const toolMapPath = path.join(tmpDir, "tool-map.json");
  const trustStorePath = path.join(tmpDir, "trust-store.sqlite");
  writeToolMap(toolMapPath);
  seedAskDecisionSignal(trustStorePath);

  const { api, hooks } = createMockApi({
    rootDir: tmpDir,
    pluginConfig: askModePluginConfig({
      toolMapPath,
      trustStorePath,
    }),
  });
  registerGateProofOpenClawPlugin(api);

  const beforeHook = hooks.get("before_tool_call");
  assert.ok(beforeHook);

  const event = {
    toolName: "exec",
    params: { command: "echo ask-block" },
  };
  const ctx = {
    sessionKey: "session-ask-block",
    agentId: "0xagent",
    toolName: "exec",
  };

  const askResult = await beforeHook(event, ctx);
  assert.equal(askResult.block, true);

  const blockResult = await beforeHook(
    {
      ...event,
      ...askActionEvent(askResult.gateproofAsk.ticket, "block"),
    },
    ctx,
  );
  assert.equal(blockResult.block, true);
  assert.match(blockResult.blockReason, /GateProof DENY/);

  const db = new DatabaseSync(trustStorePath);
  const edge = db
    .prepare(
      `
        SELECT decision, signal_kind, signal_json
        FROM normalized_signals
        WHERE target_key = ?
          AND context_tag = ?
          AND signal_kind = 'policy_override'
        LIMIT 1
      `,
    )
    .get(TARGET_PRINCIPAL_ID, EXEC_CONTEXT_TAG);
  assert.equal(edge.decision, "deny");
  assert.equal(edge.signal_kind, "policy_override");
  const signal = JSON.parse(edge.signal_json);
  assert.equal(signal.details.askAction.action, "block");
  assert.equal(signal.details.askAction.persistedOverride, true);
  db.close();

  const followUp = await beforeHook(event, {
    ...ctx,
    sessionKey: "session-ask-block-2",
  });
  assert.equal(followUp.block, true);
  assert.match(followUp.blockReason, /GateProof DENY/);
});

test("ASK action ticket is required and cannot be replayed", async () => {
  const tmpDir = makeTempDir();
  const toolMapPath = path.join(tmpDir, "tool-map.json");
  const trustStorePath = path.join(tmpDir, "trust-store.sqlite");
  writeToolMap(toolMapPath);
  seedAskDecisionSignal(trustStorePath);

  const { api, hooks } = createMockApi({
    rootDir: tmpDir,
    pluginConfig: askModePluginConfig({
      toolMapPath,
      trustStorePath,
    }),
  });
  registerGateProofOpenClawPlugin(api);

  const beforeHook = hooks.get("before_tool_call");
  assert.ok(beforeHook);

  const event = {
    toolName: "exec",
    params: { command: "echo ask-ticket" },
  };
  const ctx = {
    sessionKey: "session-ask-ticket",
    agentId: "0xagent",
    toolName: "exec",
  };

  const askResult = await beforeHook(event, ctx);
  assert.equal(askResult.block, true);

  const allowResult = await beforeHook(
    {
      ...event,
      ...askActionEvent(askResult.gateproofAsk.ticket, "allow_once"),
    },
    ctx,
  );
  assert.equal(allowResult, undefined);

  const replayResult = await beforeHook(
    {
      ...event,
      ...askActionEvent(askResult.gateproofAsk.ticket, "allow_once"),
    },
    { ...ctx, sessionKey: "session-ask-ticket-2" },
  );
  assert.equal(replayResult.block, true);
  assert.match(replayResult.blockReason, /enforcement error/i);
});
