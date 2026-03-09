import test from "node:test";
import assert from "node:assert/strict";

import {
  TRUST_WORKFLOW_ACTION_BLOCK,
  TRUST_WORKFLOW_ACTION_CANCEL,
  TRUST_WORKFLOW_ACTION_CONFIRM,
  TRUST_WORKFLOW_ACTION_ENDORSE,
  TRUST_WORKFLOW_ACTION_STATUS,
  TRUST_WORKFLOW_ACTION_TRUST,
  normalizeTrustWorkflowAction,
  parseTrustWorkflowPolicy,
} from "../src/trust-workflows.js";

test("parseTrustWorkflowPolicy defaults confirmation TTL", () => {
  assert.deepEqual(parseTrustWorkflowPolicy({}), {
    confirmationTtlSeconds: 300,
  });
});

test("parseTrustWorkflowPolicy validates TTL bounds", () => {
  assert.throws(
    () =>
      parseTrustWorkflowPolicy({
        trustWorkflows: {
          confirmationTtlSeconds: 10,
        },
      }),
    /confirmationTtlSeconds must be between/,
  );
});

test("normalizeTrustWorkflowAction supports trust and block overrides", () => {
  assert.deepEqual(
    normalizeTrustWorkflowAction({
      action: TRUST_WORKFLOW_ACTION_TRUST,
      targetPrincipalId: "0xA1B2C3",
      contextTag: "gateproof:ctx:code-exec:v2",
      riskTier: "high",
      ttlSeconds: 300,
    }),
    {
      action: TRUST_WORKFLOW_ACTION_TRUST,
      target: {
        targetId: "0xA1B2C3",
        targetRef: undefined,
        displayName: undefined,
      },
      mapping: {
        contextTag: "gateproof:ctx:code-exec:v2",
        capability: undefined,
        taskType: undefined,
        riskTier: "high",
        constraints: undefined,
      },
      ttlSeconds: 300,
    },
  );

  assert.deepEqual(
    normalizeTrustWorkflowAction({
      action: TRUST_WORKFLOW_ACTION_BLOCK,
      targetRef: "https://agents.example/demo",
      contextTag: "gateproof:ctx:writes:v2",
    }),
    {
      action: TRUST_WORKFLOW_ACTION_BLOCK,
      target: {
        targetId: undefined,
        targetRef: "https://agents.example/demo",
        displayName: undefined,
      },
      mapping: {
        contextTag: "gateproof:ctx:writes:v2",
        capability: undefined,
        taskType: undefined,
        riskTier: "high",
        constraints: undefined,
      },
      ttlSeconds: undefined,
    },
  );
});

test("normalizeTrustWorkflowAction supports endorse/status/confirm/cancel", () => {
  assert.deepEqual(
    normalizeTrustWorkflowAction({
      action: TRUST_WORKFLOW_ACTION_ENDORSE,
      emitterPrincipalId: "0xABCDEF",
      trustCircle: "custom",
    }),
    {
      action: TRUST_WORKFLOW_ACTION_ENDORSE,
      emitterPrincipalId: "0xABCDEF",
      trustCircle: "custom",
      displayName: undefined,
    },
  );

  assert.deepEqual(
    normalizeTrustWorkflowAction({
      action: TRUST_WORKFLOW_ACTION_STATUS,
      targetPrincipalId: "0xFfEe01",
      contextTag: "gateproof:ctx:code-exec:v2",
    }),
    {
      action: TRUST_WORKFLOW_ACTION_STATUS,
      target: {
        targetId: "0xFfEe01",
        targetRef: undefined,
      },
      contextTag: "gateproof:ctx:code-exec:v2",
      riskTier: "high",
      limit: 20,
    },
  );

  assert.deepEqual(
    normalizeTrustWorkflowAction({
      action: TRUST_WORKFLOW_ACTION_CONFIRM,
      ticket: "ticket-1",
    }),
    {
      action: TRUST_WORKFLOW_ACTION_CONFIRM,
      ticket: "ticket-1",
    },
  );
  assert.deepEqual(
    normalizeTrustWorkflowAction({
      action: TRUST_WORKFLOW_ACTION_CANCEL,
      ticket: "ticket-1",
    }),
    {
      action: TRUST_WORKFLOW_ACTION_CANCEL,
      ticket: "ticket-1",
    },
  );
});
