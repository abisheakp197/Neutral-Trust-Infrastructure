/**
 * The /7 authority-state rule at the receiver boundary.
 *
 * A no-revocation statement is a claim about the present. It must carry
 * `next_update`; a statement that records a withdrawal at or before the
 * instant may omit it. These cases pin that distinction in the TypeScript
 * implementation, including the replay case where the grant's exact referenced
 * statement is the only statement supplied.
 */

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { parseStrict } from "../src/json-strict.ts";
import { INCONCLUSIVE, FAIL, PASS, verify, type Obj, type Report } from "../src/verify.ts";

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(HERE, "../../..");
const VECTORS = join(ROOT, "interop/authorization-v7-vectors");

const read = (path: string) => readFileSync(path, "utf8");
const readJson = (path: string) => parseStrict(read(path)) as Obj;
const readKey = (path: string) => new Uint8Array(Buffer.from(read(path).trim(), "hex"));

function run(caseName: string, stateNames: string[] = []): Report {
  const directory = join(VECTORS, caseName);
  const receipt = readJson(join(directory, "receipt.json"));
  const options: Record<string, unknown> = {
    keyring: readJson(join(directory, "keyring.json")),
    policyDocument: readJson(join(directory, "policy.json")),
    admission: readJson(join(directory, "admission.json")),
    signerKeyId: String((receipt.signature as Obj).key_id),
  };
  if (stateNames.length === 1) {
    options.snapshotDocument = readJson(join(directory, stateNames[0]!));
  } else if (stateNames.length > 1) {
    options.snapshotDocuments = stateNames.map((name) => readJson(join(directory, name)));
  }
  return verify(read(join(directory, "receipt.json")), readKey(join(directory, "receipt.pub")), options as never);
}

function dimension(report: Report, name: string): string {
  return report.claims!.dimensions[name]?.state ?? "missing";
}

test("a current no-revocation statement establishes the grant", () => {
  const report = run("01-established", ["authority-state.json"]);
  assert.equal(report.verdict, PASS);
  assert.equal(report.claims!.authorized_execution, "established");
  assert.equal(dimension(report, "revocation_status"), "established");
});

test("the exact referenced statement without next_update is not current evidence", () => {
  const report = run("31-two-statements-latest-wins", ["authority-state-0.json"]);
  assert.equal(report.verdict, INCONCLUSIVE);
  assert.equal(report.claims!.authorized_execution, "not_established");
  assert.equal(dimension(report, "revocation_status"), "not_established");
  assert.match(report.claims!.dimensions.revocation_status!.basis, /no next_update/);
});

test("an explicit revocation before the instant is inconclusive without next_update", () => {
  const report = run("29-revocation-after-issuance", ["authority-state.json"]);
  assert.equal(report.verdict, INCONCLUSIVE);
  assert.equal(report.claims!.authorized_execution, "not_established");
  // The withdrawal is the authority's claim. Whether this receiver had applied
  // it when it answered needs the receiver's own record, which this case omits.
  assert.equal(dimension(report, "revocation_status"), "not_established");
  assert.match(report.claims!.dimensions.revocation_status!.basis, /no revocation-application record was supplied/);
});

test("the later revocation statement wins when both are supplied", () => {
  const report = run("31-two-statements-latest-wins", ["authority-state-0.json", "authority-state-1.json"]);
  assert.equal(report.verdict, INCONCLUSIVE);
  assert.equal(dimension(report, "revocation_status"), "not_established");
  // Ordering the statement is not the question here: the later statement is
  // selected, and what the receiver did about it is still unknown.
  assert.match(report.claims!.dimensions.revocation_status!.basis, /2027-05-01T09:59:00Z/);
});

test("missing authority-state evidence is inconclusive", () => {
  const report = run("10-revocation-evidence-missing");
  assert.equal(report.verdict, INCONCLUSIVE);
  assert.equal(report.claims!.authorized_execution, "not_established");
  assert.equal(dimension(report, "revocation_status"), "not_established");
});

test("a statement that does not match the reference is not evidence", () => {
  const report = run("09-revocation-statement-unbound", ["authority-state.json"]);
  assert.equal(report.verdict, INCONCLUSIVE);
  assert.equal(dimension(report, "revocation_status"), "not_established");
});

test("a stale next_update is not current evidence", () => {
  const report = run("30-authority-state-stale", ["authority-state.json"]);
  assert.equal(report.verdict, INCONCLUSIVE);
  assert.equal(dimension(report, "revocation_status"), "not_established");
});

function runAt(caseName: string, instant: string): Report {
  const directory = join(VECTORS, caseName);
  const receipt = readJson(join(directory, "receipt.json"));
  return verify(read(join(directory, "receipt.json")), readKey(join(directory, "receipt.pub")), {
    keyring: readJson(join(directory, "keyring.json")),
    policyDocument: readJson(join(directory, "policy.json")),
    admission: readJson(join(directory, "admission.json")),
    signerKeyId: String((receipt.signature as Obj).key_id),
    snapshotDocument: readJson(join(directory, "authority-state.json")),
    evaluateAt: instant,
    requireAuthorizedExecution: true,
  } as never);
}

test("delegation expiry is evaluated at the arrival instant", () => {
  const valid = runAt("33-delegation-valid-at-arrival", "2027-05-01T09:59:30Z");
  assert.equal(valid.verdict, PASS);
  const expired = runAt("34-delegation-expired-before-arrival", "2027-05-01T16:30:00Z");
  assert.equal(expired.verdict, FAIL);
  assert.equal(dimension(expired, "delegation_validity"), "contradicted");
});

test("the delegation expiry instant is inclusive", () => {
  assert.equal(runAt("35-delegation-expiry-boundary", "2027-05-01T16:00:00Z").verdict, PASS);
  assert.equal(runAt("36-delegation-expired-after-boundary", "2027-05-01T16:00:01Z").verdict, FAIL);
});

test("a parent grant that expires before arrival fails the authority window", () => {
  const report = runAt("38-parent-grant-expiry", "2027-05-01T17:30:00Z");
  assert.equal(report.verdict, FAIL);
  assert.equal(dimension(report, "authority_validity"), "contradicted");
});

const PUBLICATIONS = join(ROOT, "interop/authority-publication-vectors");

function publicationRun(
  directoryName: string,
  publicationName: string | null,
  extra: Record<string, unknown> = {},
): Report {
  const directory = join(PUBLICATIONS, directoryName);
  const options: Record<string, unknown> = {
    keyring: readJson(join(directory, "keyring.json")),
    policyDocument: readJson(join(directory, "policy.json")),
    admission: readJson(join(directory, "admission.json")),
    signerKeyId: "sha256:55338e648d9c57473ac2fd6ca28175d06486720e0d5f2deb9f9b8b5a881750bf",
    requireAppendOnlyRevocation: true,
    requireAuthorizedExecution: true,
    snapshotDocuments: [readJson(join(directory, "authority-state-0.json")),
                        readJson(join(directory, "authority-state-1.json"))],
    ...extra,
  };
  if (publicationName !== null) {
    options.authorityPublication = readJson(join(directory, publicationName));
    options.authorityPublicationKey = readKey(join(directory, "publication.pub"));
    options.authorityPublicationLogId = "log:authority:example";
  }
  return verify(read(join(directory, "receipt.json")), readKey(join(directory, "receipt.pub")), options as never);
}

test("an endpoint statement alone does not establish append-only evidence", () => {
  const directory = join(PUBLICATIONS, "endpoint-only");
  const report = verify(read(join(directory, "receipt.json")), readKey(join(directory, "receipt.pub")), {
    keyring: readJson(join(directory, "keyring.json")),
    policyDocument: readJson(join(directory, "policy.json")),
    admission: readJson(join(directory, "admission.json")),
    signerKeyId: "sha256:55338e648d9c57473ac2fd6ca28175d06486720e0d5f2deb9f9b8b5a881750bf",
    snapshotDocument: readJson(join(directory, "authority-state.json")),
    requireAppendOnlyRevocation: true,
    requireAuthorizedExecution: true,
  } as never);
  assert.equal(report.verdict, INCONCLUSIVE);
  assert.equal(dimension(report, "revocation_status"), "not_established");
  assert.match(report.claims!.dimensions.revocation_status!.basis, /no append-only publication evidence/);
});

test("an append-only record proves a later revocation", () => {
  const report = publicationRun("later-revocation", "publication.json");
  assert.equal(report.verdict, INCONCLUSIVE);
  assert.equal(report.claims!.authorized_execution, "not_established");
  // The log proves the withdrawal happened. It says nothing about when this
  // receiver applied it, so the ordering question stays open.
  assert.equal(dimension(report, "revocation_status"), "not_established");
  const publication = (report.claims!.time as Obj).revocation_publication as Obj;
  assert.equal(publication.verified, true);
  assert.equal(publication.append_only, true);
});

test("a publication without a previous checkpoint is not append-only evidence", () => {
  const report = publicationRun("later-revocation", "publication-no-previous.json");
  assert.equal(report.verdict, INCONCLUSIVE);
  assert.equal(dimension(report, "revocation_status"), "not_established");
  const publication = (report.claims!.time as Obj).revocation_publication as Obj;
  assert.equal(publication.verified, false);
});

test("a publication whose root does not match its entries is not evidence", () => {
  const report = publicationRun("later-revocation", "publication-invalid.json");
  assert.equal(report.verdict, INCONCLUSIVE);
  assert.equal(dimension(report, "revocation_status"), "not_established");
  assert.match(
    String(((report.claims!.time as Obj).revocation_publication as Obj).reason),
    /entry list hashes/,
  );
});
