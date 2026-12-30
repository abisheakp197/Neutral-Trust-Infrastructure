/**
 * Promptness, answered by the TypeScript implementation.
 *
 * The first block runs `interop/promptness/cases.json` through this library, so
 * the two implementations are held to the same answer on the same bytes. The
 * second block builds the records by hand, because a case file cannot show what
 * has to change for an answer to change.
 *
 * The property under test throughout: an interval exists only when two
 * authentic readings come from one named clock domain and the log committed them
 * in order. Everything else is `not_established`, and `not_established` is never
 * turned into a pass.
 */

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import { parseStrict } from "../src/json-strict.ts";
import { KIND_REVOCATION_APPLIED, KIND_REVOCATION_RECEIVED, loadMembership } from "../src/ordering.ts";
import { signatureVerifies } from "../src/pqc.ts";
import {
  EXCEEDED,
  NOT_EVALUABLE,
  WITHIN,
  bindCommit,
  conditions,
  holdSuggestion,
  evaluate,
  loadProfile,
  loadReceipt,
  loadReceipts,
  profileDocument,
  receiptDigest,
  report,
  type Receipt,
} from "../src/promptness.ts";
import { body, keyId, loadApplication, statementDigest } from "../src/revocation-applied.ts";

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(HERE, "../../..");
const PACKAGE = join(ROOT, "interop/promptness");

const readJson = (path: string) => parseStrict(readFileSync(path, "utf8")) as Record<string, unknown>;
/** A mutable copy for a test that edits a record. Not for canonical bytes. */
const readPlain = (path: string) => JSON.parse(readFileSync(path, "utf8")) as Record<string, unknown>;
const readKey = (path: string) => new Uint8Array(Buffer.from(readFileSync(path, "utf8").trim(), "hex"));

const KEYS: Record<string, Uint8Array> = {};
for (const entry of (readJson(join(PACKAGE, "keyring.json")).keys as Array<Record<string, unknown>>) ?? []) {
  KEYS[String(entry.key_id)] = new Uint8Array(Buffer.from(String(entry.public_key), "hex"));
}
const PUBLIC = readKey(join(PACKAGE, "keys/VERIFIER.pub"));
const MEMBERSHIP = loadMembership(readJson(join(PACKAGE, "membership.json")));
const CASES = readJson(join(PACKAGE, "cases.json")).cases as Array<Record<string, unknown>>;

function loadCase(spec: Record<string, unknown>): ReturnType<typeof evaluate> {
  const receipts = ((spec.receipts as string[]) ?? []).map((name) => readJson(join(PACKAGE, name)));
  const applications = ((spec.applications as string[]) ?? []).map((name) => readJson(join(PACKAGE, name)));
  const authority =
    "authority_state" in spec ? (spec.authority_state as string | null) : "base/authority-state.json";
  const statusRecord = authority === null ? null : readJson(join(PACKAGE, authority));
  const profile = loadProfile(readJson(join(PACKAGE, (spec.profile as string) ?? "profile-30s.json")));
  const receipt = loadReceipts(receipts, signatureVerifies, {
    keys: KEYS,
    publicKey: PUBLIC,
    statusRecord,
    expectedVerifierId: "org:example:receiver",
  });
  const application = loadApplication(applications, signatureVerifies, {
    keys: KEYS,
    publicKey: PUBLIC,
    statusRecord,
    expectedVerifierId: "org:example:receiver",
  });
  for (const [record, name, kind] of [
    [receipt, spec.received_commit, KIND_REVOCATION_RECEIVED],
    [application, spec.applied_commit, KIND_REVOCATION_APPLIED],
  ] as Array<[Receipt | typeof application, string | undefined, string]>) {
    if (!name || record.document === null || !record.verified) continue;
    const bound = bindCommit(record.document, kind, readJson(join(PACKAGE, name)), MEMBERSHIP, KEYS);
    record.commit = bound.commit;
    record.commitOk = bound.problem === null;
    record.commitWhy = bound.problem ?? "verified";
  }
  return evaluate(receipt, application, profile, {
    receivedCommit: receipt.commit,
    appliedCommit: application.commit,
    membership: MEMBERSHIP,
    keys: KEYS,
  });
}

test("every pinned case gives the pinned answer", () => {
  assert.ok(CASES.length >= 20);
  for (const spec of CASES) {
    const answer = loadCase(spec);
    const expected = spec.expect as Record<string, unknown>;
    const label = String(spec.name);
    assert.equal(answer.result, expected.promptness, `${label}: result`);
    for (const [dimension, state] of Object.entries((expected.dimensions as Record<string, string>) ?? {})) {
      assert.equal(answer.claims[dimension]?.state, state, `${label}: ${dimension}`);
    }
    for (const reason of (expected.reasons as string[]) ?? []) {
      assert.ok(answer.reasons.includes(reason), `${label}: reason ${reason} in ${answer.reasons}`);
    }
    if (Array.isArray(expected.contradicted)) {
      assert.deepEqual(report(answer).contradicted_dimensions, expected.contradicted, `${label}: contradicted`);
    }
  }
});

test("an interval is only computed from one named clock domain", () => {
  const receipt = readJson(join(PACKAGE, "received-within.json"));
  const application = readJson(join(PACKAGE, "applied-failover.json"));
  const loaded = loadReceipt(receipt, signatureVerifies, { keys: KEYS, publicKey: PUBLIC });
  const applied = loadApplication(application, signatureVerifies, { keys: KEYS, publicKey: PUBLIC });
  const answer = evaluate(loaded, applied, loadProfile(profileDocument(30)));
  assert.equal(answer.claims.clock_comparability?.state, "not_established");
  assert.equal(answer.elapsedSeconds, null);
  assert.equal(answer.result, NOT_EVALUABLE);
});

test("no profile means no bound, and no bound is never a pass", () => {
  const receipt = readJson(join(PACKAGE, "received-within.json"));
  const application = readJson(join(PACKAGE, "applied-within.json"));
  const answer = evaluate(
    loadReceipt(receipt, signatureVerifies, { keys: KEYS, publicKey: PUBLIC }),
    loadApplication(application, signatureVerifies, { keys: KEYS, publicKey: PUBLIC }),
    loadProfile(null),
  );
  assert.equal(answer.result, "bound_unset");
  assert.notEqual(answer.result, WITHIN);
});

test("the authority's timestamp is not read to measure anything", () => {
  const moved = readPlain(join(PACKAGE, "received-within.json"));
  // Same signed receipt, and a statement whose revoked_at is hours later: the
  // receipt is refused rather than remeasured against the new time.
  const statement = readJson(join(PACKAGE, "authority-state-other.json"));
  const refused = loadReceipt(moved, signatureVerifies, {
    keys: KEYS,
    publicKey: PUBLIC,
    statusRecord: statement,
  });
  assert.equal(refused.verified, false);
  const accepted = loadReceipt(moved, signatureVerifies, {
    keys: KEYS,
    publicKey: PUBLIC,
    statusRecord: readJson(join(PACKAGE, "base/authority-state.json")),
  });
  assert.equal(accepted.verified, true);
  assert.equal(accepted.receivedAt?.toISOString(), "2027-05-01T09:30:00.000Z");
});

test("a receipt edited after signing is not a reading", () => {
  const edited = readPlain(join(PACKAGE, "received-within.json"));
  edited.received_at = "2027-05-01T09:00:00.000Z";
  const loaded = loadReceipt(edited, signatureVerifies, { keys: KEYS, publicKey: PUBLIC });
  assert.equal(loaded.verified, false);
  assert.equal(loaded.receivedAt, null);
});

test("two receipts that disagree about the time leave no time to read", () => {
  const merged = loadReceipts(
    [readJson(join(PACKAGE, "received-duplicate-a.json")), readJson(join(PACKAGE, "received-duplicate-b.json"))],
    signatureVerifies,
    { keys: KEYS, publicKey: PUBLIC },
  );
  assert.equal(merged.verified, false);
  assert.equal(merged.receivedAt, null);
});

test("a commit for another record is not this record's position", () => {
  const receipt = readJson(join(PACKAGE, "received-within.json"));
  const applied = readJson(join(PACKAGE, "applied-within.json"));
  const own = bindCommit(receipt, KIND_REVOCATION_RECEIVED, readJson(join(PACKAGE, "commit-received-within.json")), MEMBERSHIP, KEYS);
  assert.notEqual(own.commit, null);
  const swapped = bindCommit(
    applied,
    KIND_REVOCATION_APPLIED,
    readJson(join(PACKAGE, "commit-received-within.json")),
    MEMBERSHIP,
    KEYS,
  );
  assert.equal(swapped.commit, null);
  assert.match(String(swapped.problem), /not "revocation\.applied"|belongs to another record/);
});

test("a report carries no verdict of its own", () => {
  const document = report(loadCase(CASES[0] as Record<string, unknown>));
  assert.equal(document.schema, "nti.promptness.report/1");
  for (const forbidden of ["final_verdict", "authorized_execution", "verdict", "disposition"]) {
    assert.ok(!(forbidden in document), `${forbidden} must not appear in a promptness report`);
  }
});

test("the receipt digest a record cites is over the whole signed document", () => {
  const receipt = readJson(join(PACKAGE, "received-within.json"));
  const application = readJson(join(PACKAGE, "applied-within.json")) as Record<string, unknown>;
  const cited = (application.received as Record<string, unknown>).digest;
  assert.equal(cited, receiptDigest(receipt));
  // The citation is over the whole document, so it differs from a digest over
  // the body alone: re-signing the same fields produces a new citation.
  const bodyOnly =
    "sha256:" + createHash("sha256").update(Buffer.from(body(receipt))).digest("hex");
  assert.notEqual(cited, bodyOnly);
});

test("the key the receipt names is the key the receiver holds", () => {
  assert.equal(keyId(PUBLIC), (readJson(join(PACKAGE, "received-within.json")).signature as Record<string, unknown>).key_id);
});

test("a tighter profile turns a pass into a miss on the same bytes", () => {
  const receipt = loadReceipt(readJson(join(PACKAGE, "received-within.json")), signatureVerifies, {
    keys: KEYS,
    publicKey: PUBLIC,
  });
  const application = loadApplication(readJson(join(PACKAGE, "applied-within.json")), signatureVerifies, {
    keys: KEYS,
    publicKey: PUBLIC,
  });
  const receivedCommit = readJson(join(PACKAGE, "commit-received-within.json"));
  const appliedCommit = readJson(join(PACKAGE, "commit-applied-within.json"));
  const loose = evaluate(receipt, application, loadProfile(profileDocument(30)), {
    receivedCommit,
    appliedCommit,
    membership: MEMBERSHIP,
    keys: KEYS,
  });
  const tight = evaluate(receipt, application, loadProfile(profileDocument(1)), {
    receivedCommit,
    appliedCommit,
    membership: MEMBERSHIP,
    keys: KEYS,
  });
  assert.equal(loose.result, WITHIN);
  assert.equal(tight.result, EXCEEDED);
});

test("every unmet dimension becomes a machine-checkable condition", () => {
  const answer = loadCase({ ...(CASES.find((item) => item.name === "no-bound-in-profile") as object) });
  const offered = conditions(answer);
  assert.deepEqual(
    offered.map((item) => item.dimension),
    ["application_delay"],
  );
  assert.equal(offered[0]?.state, "established");
  const hold = holdSuggestion(answer, "risk@example.org", 3600);
  assert.equal(hold.owner, "risk@example.org");
  assert.equal((hold.condition_check as Record<string, unknown>).dimension, "application_delay");
});

test("a contradicted dimension is a finding, not a gap", () => {
  const answer = loadCase({ ...(CASES.find((item) => item.name === "exceeded") as object) });
  const offered = conditions(answer);
  assert.equal(offered[0]?.dimension, "application_delay");
  assert.equal(offered[0]?.state, "contradicted");
  assert.match(String(holdSuggestion(answer, "risk@example.org", 60).condition), /contradicted/);
});
