import test from "node:test";
import assert from "node:assert/strict";
import path from "node:path";

import { openTrustStore } from "../src/store.js";
import {
  TRUST_CIRCLE_MY_CONTACTS,
  TRUST_CIRCLE_ONLY_ME,
  canonicalizePrincipalId,
  filterSignalsByTrustCircle,
  listTrustCircleMembers,
  parseTrustCirclePolicy,
  principalIdFromEmitterId,
} from "../src/trust-circles.js";
import { makeTempDir } from "../testing/helpers.js";

test("parseTrustCirclePolicy defaults to onlyMe with empty allowlists", () => {
  const policy = parseTrustCirclePolicy({});
  assert.equal(policy.default, TRUST_CIRCLE_ONLY_ME);
  assert.deepEqual(policy.endorsers.myContacts, []);
});

test("canonicalizePrincipalId lowercases hex principals", () => {
  assert.equal(canonicalizePrincipalId("0xABCD"), "0xabcd");
});

test("principalIdFromEmitterId resolves runtime emitters", () => {
  assert.equal(principalIdFromEmitterId("runtime:0xABCD"), "0xabcd");
  assert.equal(
    principalIdFromEmitterId("runtime:0xABCD@ed25519:1234567890abcdef"),
    "0xabcd",
  );
  assert.equal(principalIdFromEmitterId("did:key:z6Mk123"), "did:key:z6Mk123");
});

test("listTrustCircleMembers merges decider, config members, and stored emitters", () => {
  const tmpDir = makeTempDir();
  const store = openTrustStore(path.join(tmpDir, "trust-store.sqlite"));
  store.upsertTrustedEmitter({
    principalId: "0xcontact-b",
    trustCircle: TRUST_CIRCLE_MY_CONTACTS,
    source: "workflow",
    createdAt: 1,
    updatedAt: 1,
  });

  const policy = parseTrustCirclePolicy({
    trustCircles: {
      default: TRUST_CIRCLE_MY_CONTACTS,
      endorsers: {
        myContacts: ["0xcontact-a"],
      },
    },
  });
  assert.deepEqual(
    listTrustCircleMembers(policy, "0xdecider", store).sort(),
    ["0xcontact-a", "0xcontact-b", "0xdecider"].sort(),
  );
  store.close();
});

test("filterSignalsByTrustCircle keeps self and allowed contacts", () => {
  const tmpDir = makeTempDir();
  const store = openTrustStore(path.join(tmpDir, "trust-store.sqlite"));
  store.upsertTrustedEmitter({
    principalId: "0xcontact",
    trustCircle: TRUST_CIRCLE_MY_CONTACTS,
    source: "workflow",
    createdAt: 1,
    updatedAt: 1,
  });
  const policy = parseTrustCirclePolicy({
    trustCircles: {
      default: TRUST_CIRCLE_MY_CONTACTS,
    },
  });

  const filtered = filterSignalsByTrustCircle(
    policy,
    "0xdecider",
    store,
    [
      { emitterId: "runtime:0xdecider@ed25519:self" },
      { emitterId: "runtime:0xcontact@ed25519:peer" },
      { emitterId: "runtime:0xother" },
    ],
  );

  assert.equal(filtered.length, 2);
  assert.deepEqual(
    filtered.map((signal) => principalIdFromEmitterId(signal.emitterId)).sort(),
    ["0xcontact", "0xdecider"].sort(),
  );
  store.close();
});
