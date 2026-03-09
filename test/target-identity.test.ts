import test from "node:test";
import assert from "node:assert/strict";
import path from "node:path";

import { openTrustStore } from "../src/store.js";
import {
  computeTargetKey,
  linkTargetIdentity,
  registerTargetIdentity,
  resolveCanonicalTargetIdentity,
  resolveTargetIdentity,
} from "../src/target-identity.js";
import { makeTempDir } from "../testing/helpers.js";

test("resolveTargetIdentity preserves semantic query params and strips tracking params", () => {
  const target = resolveTargetIdentity(
    {
      decider: "0xdecider",
      trustStorePath: "/tmp/gateproof-openclaw-target-identity-test.sqlite",
    },
    {},
    {
      targetRef: "https://Example.com/api/v1/agent/?provider=openai&utm_source=newsletter&model=gpt-5&gclid=abc123",
    },
  );

  assert.equal(target.targetRef, "https://example.com/api/v1/agent?model=gpt-5&provider=openai");
});

test("computeTargetKey uses canonical targetRef hashing", () => {
  const rawTargetKey = computeTargetKey({
    targetRef: "https://Example.com/api/v1/agent/?provider=openai&utm_source=newsletter",
  });
  const canonicalTargetKey = computeTargetKey({
    targetRef: "https://example.com/api/v1/agent?provider=openai",
  });

  assert.equal(rawTargetKey, canonicalTargetKey);
});

test("unlinked targetId plus targetRef stays keyed to the soft identity until explicitly linked", () => {
  const tmpDir = makeTempDir();
  const trustStorePath = path.join(tmpDir, "trust-store.sqlite");
  const store = openTrustStore(trustStorePath);
  const config = {
    decider: "0xdecider",
    trustStorePath,
  };

  try {
    const target = resolveTargetIdentity(config, {}, {
      targetId: "did:key:z6MkVerifiedAgent",
      targetRef: "https://Example.com/agent/?utm_source=test&model=gpt-5",
    });
    registerTargetIdentity(store, target, "test");

    assert.match(target.targetKey, /^sha256:[0-9a-f]{64}$/);
    assert.equal(store.resolveTargetAlias({ aliasKey: "did:key:z6MkVerifiedAgent" }), undefined);

    const canonical = resolveCanonicalTargetIdentity(store, target);
    assert.equal(canonical.targetKey, target.targetKey);
    assert.equal(canonical.targetId, undefined);
    assert.equal(canonical.targetRef, "https://example.com/agent?model=gpt-5");

    const linked = linkTargetIdentity(
      store,
      {
        targetId: "did:key:z6MkVerifiedAgent",
        targetRef: "https://example.com/agent?model=gpt-5",
        linkProof: {
          type: "endpoint_assertion",
          source: "target-identity-test",
        },
      },
      "test-link",
    );
    const canonicalAfterLink = resolveCanonicalTargetIdentity(store, target);

    assert.equal(linked.targetKey, "did:key:z6MkVerifiedAgent");
    assert.equal(canonicalAfterLink.targetKey, "did:key:z6MkVerifiedAgent");
    assert.equal(canonicalAfterLink.targetId, "did:key:z6MkVerifiedAgent");
  } finally {
    store.close();
  }
});
