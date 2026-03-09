import test from "node:test";
import assert from "node:assert/strict";

import { authorizeLocalSignals, rankLocalTargets } from "../src/decision-engine.js";

function executionSignal({
  signalId,
  emitterId = "runtime:0xdecider",
  signalScore = 90,
  confidence = 55,
  polarity = 1,
  observedAt = "2026-03-06T10:00:00.000Z",
}) {
  return {
    signalId,
    signalKind: "execution_outcome",
    emitterId,
    decision: signalScore >= 70 ? "allow" : signalScore <= 30 ? "deny" : "ask",
    outcomeStatus: polarity > 0 ? "success" : "fail",
    signalScore,
    confidence,
    polarity,
    observedAt,
    signal: {},
  };
}

test("authorizeLocalSignals denies when there is no evidence", () => {
  const result = authorizeLocalSignals({
    policy: { riskTier: "high" },
    signals: [],
  });
  assert.equal(result.authorizeDecision, "DENY");
  assert.equal(result.score, 0);
  assert.equal(result.confidence, 0);
});

test("authorizeLocalSignals escalates when evidence is positive but insufficient for high-risk allow", () => {
  const result = authorizeLocalSignals({
    policy: { riskTier: "high" },
    signals: [executionSignal({ signalId: "s1" })],
  });
  assert.equal(result.authorizeDecision, "ESCALATE");
  assert.equal(result.decision, "ask");
  assert.equal(result.sampleSize, 1);
});

test("authorizeLocalSignals allows when repeated positive evidence clears thresholds", () => {
  const result = authorizeLocalSignals({
    policy: { riskTier: "high" },
    signals: [
      executionSignal({ signalId: "s1", emitterId: "runtime:0xdecider" }),
      executionSignal({ signalId: "s2", emitterId: "runtime:0xpeer1" }),
      executionSignal({ signalId: "s3", emitterId: "runtime:0xpeer2" }),
    ],
  });
  assert.equal(result.authorizeDecision, "ALLOW");
  assert.equal(result.decision, "allow");
  assert.ok(result.score >= 85);
  assert.ok(result.confidence >= 55);
});

test("authorizeLocalSignals escalates when policy caps require a requested action payload", () => {
  const result = authorizeLocalSignals({
    policy: {
      riskTier: "medium",
      amountCapUsd: 50,
      scope: { repo: "example/repo", branch: "main" },
    },
    signals: [
      executionSignal({ signalId: "s1", emitterId: "runtime:0xdecider@ed25519:self" }),
      executionSignal({ signalId: "s2", emitterId: "runtime:0xpeer1@ed25519:peer1" }),
      executionSignal({ signalId: "s3", emitterId: "runtime:0xpeer2@ed25519:peer2" }),
    ],
  });
  assert.equal(result.authorizeDecision, "ESCALATE");
  assert.equal(result.policyCaveats.length >= 2, true);
  assert.match(result.why[0], /Policy cap/);
});

test("authorizeLocalSignals denies when the requested action exceeds policy caps", () => {
  const result = authorizeLocalSignals({
    policy: {
      riskTier: "medium",
      amountCapUsd: 50,
      scope: { repo: "example/repo", branch: "main" },
    },
    requestedAction: {
      actionType: "payment",
      amountUsd: 75,
      scope: { repo: "example/repo", branch: "dev" },
    },
    signals: [
      executionSignal({ signalId: "s1", emitterId: "runtime:0xdecider@ed25519:self" }),
      executionSignal({ signalId: "s2", emitterId: "runtime:0xpeer1@ed25519:peer1" }),
      executionSignal({ signalId: "s3", emitterId: "runtime:0xpeer2@ed25519:peer2" }),
    ],
  });
  assert.equal(result.authorizeDecision, "DENY");
  assert.equal(result.requestedAction.amountUsd, 75);
  assert.match(result.why[0], /Requested amount/);
});

test("authorizeLocalSignals honors deny overrides", () => {
  const result = authorizeLocalSignals({
    policy: { riskTier: "low" },
    signals: [
      {
        signalId: "override-1",
        signalKind: "policy_override",
        emitterId: "runtime:0xdecider",
        decision: "deny",
        outcomeStatus: "policy_denied",
        signalScore: 0,
        confidence: 100,
        polarity: -1,
        observedAt: "2026-03-06T10:00:00.000Z",
        signal: {
          details: {
            askAction: {
              action: "block",
            },
          },
        },
      },
      executionSignal({ signalId: "s1" }),
    ],
  });
  assert.equal(result.authorizeDecision, "DENY");
  assert.equal(result.directOverride.decision, "deny");
});

test("rankLocalTargets orders candidates by score and confidence", () => {
  const ranked = rankLocalTargets({
    policy: { riskTier: "medium" },
    targets: [
      {
        targetKey: "t1",
        targetId: "0xt1",
        signals: [executionSignal({ signalId: "t1-s1", signalScore: 75, confidence: 40 })],
      },
      {
        targetKey: "t2",
        targetId: "0xt2",
        signals: [
          executionSignal({ signalId: "t2-s1", signalScore: 90, confidence: 60 }),
          executionSignal({ signalId: "t2-s2", signalScore: 92, confidence: 62, emitterId: "runtime:0xpeer" }),
        ],
      },
      {
        targetKey: "t3",
        targetId: "0xt3",
        signals: [executionSignal({ signalId: "t3-s1", signalScore: 20, confidence: 50, polarity: -1 })],
      },
    ],
  });

  assert.deepEqual(
    ranked.rankedTargets.map((candidate) => candidate.targetKey),
    ["t2", "t1", "t3"],
  );
  assert.equal(ranked.rankedTargets[0].decisionHint.startsWith("allow-"), true);
  assert.equal(ranked.rankedTargets[2].authorizeDecision, "ESCALATE");
});

test("rankLocalTargets supports fastest acceptable provider objective", () => {
  const ranked = rankLocalTargets({
    policy: {
      riskTier: "medium",
      objective: "fastest_acceptable_provider",
    },
    targets: [
      {
        targetKey: "slow-safe",
        targetId: "0xslow",
        signals: [
          {
            ...executionSignal({ signalId: "slow-1", signalScore: 92, confidence: 65 }),
            signal: { details: { observation: { latencyMs: 800 } } },
          },
          {
            ...executionSignal({ signalId: "slow-2", signalScore: 90, confidence: 60, emitterId: "runtime:0xpeer" }),
            signal: { details: { observation: { latencyMs: 780 } } },
          },
        ],
      },
      {
        targetKey: "fast-safe",
        targetId: "0xfast",
        signals: [
          {
            ...executionSignal({ signalId: "fast-1", signalScore: 88, confidence: 60 }),
            signal: { details: { observation: { latencyMs: 120 } } },
          },
          {
            ...executionSignal({ signalId: "fast-2", signalScore: 87, confidence: 58, emitterId: "runtime:0xpeer" }),
            signal: { details: { observation: { latencyMs: 140 } } },
          },
        ],
      },
    ],
  });

  assert.equal(ranked.objective, "fastest_acceptable_provider");
  assert.deepEqual(
    ranked.rankedTargets.map((candidate) => candidate.targetKey),
    ["fast-safe", "slow-safe"],
  );
  assert.equal(ranked.rankedTargets[0].metrics.averageLatencyMs < ranked.rankedTargets[1].metrics.averageLatencyMs, true);
});
