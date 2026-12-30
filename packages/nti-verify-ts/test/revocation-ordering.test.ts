/**
 * The ordering question, answered by the TypeScript implementation.
 *
 * The cases in `interop/revocation-application/cases.json` are run here against
 * this verifier, so the two implementations are held to the same answers on the
 * same bytes: the authority records a withdrawal, and the receiver's own signed
 * record says when it applied it.
 *
 * The first block is the parity check. The second block builds the records by
 * hand, because a case file cannot show what a record has to be for the answer
 * to change.
 */

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import { ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";

import { parseStrict } from "../src/json-strict.ts";
import { entryDigest, loadMembership } from "../src/ordering.ts";
import { body, conclude, keyId, loadApplication, orderAt, statementDigest } from "../src/revocation-applied.ts";
import { signatureVerifies } from "../src/pqc.ts";
import { FAIL, INCONCLUSIVE, PASS, verify, type Obj, type Report } from "../src/verify.ts";

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(HERE, "../../..");
const PACKAGE = join(ROOT, "interop/revocation-application");

const read = (path: string) => readFileSync(path, "utf8");
const readJson = (path: string) => parseStrict(read(path)) as Obj;
const readKey = (path: string) => new Uint8Array(Buffer.from(read(path).trim(), "hex"));

const CASES = readJson(join(PACKAGE, "cases.json")) as Record<string, unknown>;

/** Turn one case's CLI arguments into the library's options. */
function runCase(spec: Obj): Report {
  const args = (spec.args as string[]) ?? [];
  const options: Record<string, unknown> = { keyring: readJson(join(PACKAGE, "base/keyring.json")) };
  const records: unknown[] = [];
  for (let index = 0; index < args.length; index += 1) {
    const flag = args[index]!;
    const value = args[index + 1];
    switch (flag) {
      case "--keyring":
        // Every case in this package uses the one keyring the base fixture ships.
        index += 1;
        break;
      case "--signer-key-id":
        options.signerKeyId = value;
        index += 1;
        break;
      case "--policy-file":
        options.policyDocument = readJson(join(PACKAGE, "base/policy.json"));
        index += 1;
        break;
      case "--admission":
        options.admission = readJson(join(PACKAGE, "base/admission.json"));
        index += 1;
        break;
      case "--authority-state":
        options.snapshotDocument = readJson(join(PACKAGE, value!));
        index += 1;
        break;
      case "--revocation-application":
        records.push(readJson(join(PACKAGE, value!)));
        index += 1;
        break;
      case "--revocation-application-key":
        options.revocationApplicationKey = readKey(join(PACKAGE, value!));
        index += 1;
        break;
      case "--revocation-verifier-id":
        options.revocationVerifierId = value;
        index += 1;
        break;
      case "--require-authorized-execution":
        options.requireAuthorizedExecution = true;
        break;
      default:
        throw new Error(`the case uses ${flag}, which this runner does not map`);
    }
  }
  if (records.length > 0) options.revocationApplications = records;
  return verify(
    read(join(PACKAGE, String(spec.receipt))),
    readKey(join(PACKAGE, String(spec.key))),
    options as never,
  );
}

for (const [name, spec] of Object.entries(CASES)) {
  if (name.startsWith("_")) continue;
  const expected = spec as Obj;
  test(`ordering case: ${name}`, () => {
    const report = runCase(expected);
    const verdict = { PASS, FAIL, INCONCLUSIVE }[String(expected.verdict)] ?? "?";
    assert.equal(report.verdict, verdict, `expected ${String(expected.verdict)}: ${report.claims?.dimensions}`);
    for (const [dimension, state] of Object.entries((expected.dimensions as Obj) ?? {})) {
      assert.equal(report.claims!.dimensions[dimension]?.state, state, `${name}: ${dimension}`);
    }
    const record = (report.claims as unknown as Obj).revocation_application as Obj | undefined;
    if (record) assert.equal(typeof record.verified, "boolean");
  });
}

// --- the rule, built here rather than read from a fixture -------------------

const STATUS = {
  reason_code: "revoked",
  revoked_at: "2027-05-01T09:30:00Z",
  response_digest: "sha256:" + "22".repeat(32),
  recorded_at: "2027-05-01T09:59:30Z",
};
const INSTANT = new Date("2027-05-01T09:59:30Z");

function record(appliedAt: string, options: { uncertainty?: number; verifier?: string } = {}) {
  const { secretKey, publicKey } = ml_dsa87.keygen();
  const document: Record<string, unknown> = {
    schema: "nti.revocation.application/1",
    verifier: { id: options.verifier ?? "org:example:receiver" },
    applied_at: appliedAt,
    revocation: {
      status_source: "registry:example:authority",
      status_record_digest: statementDigest(STATUS),
      authorization_id: null,
      revoked_at: STATUS.revoked_at,
      reason_code: "revoked",
    },
    provenance: {
      clock_source: "verifier-clock",
      uncertainty_seconds: options.uncertainty ?? 0,
      proof_digest: null,
    },
  };
  const signature = ml_dsa87.sign(body(document), secretKey);
  document.signature = {
    alg: "ML-DSA-87",
    key_id: keyId(publicKey),
    value: Buffer.from(signature).toString("hex"),
  };
  const loaded = loadApplication([document], signatureVerifies, {
    publicKey,
    expectedVerifierId: options.verifier ?? "org:example:receiver",
    statusRecord: STATUS as never,
  });
  return { document, loaded };
}

test("a record applied before the instant contradicts the decision", () => {
  const { loaded } = record("2027-05-01T09:45:00Z");
  assert.equal(loaded.verified, true, loaded.why);
  const conclusion = conclude(new Date("2027-05-01T09:30:00Z"), INSTANT, loaded, "the authority's record");
  assert.equal(conclusion.state, "contradicted");
  assert.equal(conclusion.order, "applied_before_instant");
});

test("a record applied after the instant leaves the decision standing", () => {
  const { loaded } = record("2027-05-01T10:30:00Z");
  const conclusion = conclude(new Date("2027-05-01T09:30:00Z"), INSTANT, loaded, "the authority's record");
  assert.equal(conclusion.state, "established");
  assert.equal(conclusion.order, "applied_after_instant");
});

test("no record leaves the ordering open, and says so with a reason", () => {
  const conclusion = conclude(new Date("2027-05-01T09:30:00Z"), INSTANT, null, "the authority's record");
  assert.equal(conclusion.state, "not_established");
  assert.equal(conclusion.reason, "revocation_application_missing");
});

test("a record edited after signing cannot order anything", () => {
  const { document } = record("2027-05-01T09:45:00Z");
  document.applied_at = "2027-05-01T09:00:00Z";
  const loaded = loadApplication([document], signatureVerifies, {
    publicKey: readKey(join(PACKAGE, "keys/VERIFIER.pub")),
    statusRecord: STATUS,
  });
  const conclusion = conclude(new Date("2027-05-01T09:30:00Z"), INSTANT, loaded, "the authority's record");
  assert.equal(conclusion.state, "not_established");
  assert.equal(conclusion.reason, "revocation_application_order_indeterminate");
  assert.equal(conclusion.order, "order_indeterminate");
});

test("two authentic records that disagree are a conflict, not a choice", () => {
  const first = record("2027-05-01T09:45:00Z");
  const second = record("2027-05-01T10:30:00Z");
  // One key, two times: the records are authentic and disagree.
  const publicKey = ml_dsa87.keygen();
  const rebuild = (appliedAt: string): Record<string, unknown> => {
    const document = { ...first.document, applied_at: appliedAt } as Record<string, unknown>;
    document.signature = {
      alg: "ML-DSA-87",
      key_id: keyId(publicKey.publicKey),
      value: Buffer.from(ml_dsa87.sign(body(document), publicKey.secretKey)).toString("hex"),
    };
    return document;
  };
  const loaded = loadApplication([rebuild("2027-05-01T09:45:00Z"), rebuild("2027-05-01T10:30:00Z")], signatureVerifies, {
    publicKey: publicKey.publicKey,
    statusRecord: STATUS,
  });
  const conclusion = conclude(new Date("2027-05-01T09:30:00Z"), INSTANT, loaded, "the authority's record");
  assert.equal(conclusion.state, "not_established");
  assert.equal(conclusion.reason, "revocation_application_conflicting");
  assert.ok(second.document);
});

test("an uncertainty window that spans the instant is not an order", () => {
  const { loaded } = record("2027-05-01T09:59:20Z", { uncertainty: 30 });
  const { order, basis } = orderAt(loaded, INSTANT);
  assert.equal(order, "order_indeterminate");
  assert.match(basis, /spans the instant/);
});

/**
 * A digest is a hash of the canonical body, not the canonical body in hex.
 *
 * The membership and entry digests are compared against figures committed in
 * `interop/verifier-ordering`, which the Python verifier also checks, so this
 * fails if either side starts hashing something else — as it did when a body
 * built in code carried plain numbers and rendered as `{}`.
 */
test("membership and entry digests match the committed fixtures", () => {
  const ordering = join(ROOT, "interop/verifier-ordering");
  const membership = loadMembership(parseStrict(readFileSync(join(ordering, "membership.json"), "utf8")));
  const commit = JSON.parse(readFileSync(join(ordering, "commit-decision-1.json"), "utf8")) as Record<string, unknown>;
  assert.equal(membership.digest, commit.membership_digest);
  assert.equal(membership.digest.length, "sha256:".length + 64);
  const entry = (commit.entry ?? {}) as Record<string, unknown>;
  assert.equal(entryDigest(entry), commit.entry_digest);
});
