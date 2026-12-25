/**
 * The command line contract: a CI gate swaps the Python verifier for this one
 * without changing what an exit code means.
 */

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const CLI = resolve(HERE, "../src/cli.ts");
const ROOT = resolve(HERE, "../../..");
const FIXTURES = join(ROOT, "packages/nti-conformance/tests/fixtures");
const KEY = join(FIXTURES, "WIMSE-EX-01.pub");
const REHT = join(ROOT, "reports/participant-evaluations/reht");
const REHT_KEY = join(ROOT, "interop/external/njal-2026-12/vectors/keys/NJAL-EX-01.pub");

function run(args: string[]): { status: number; stdout: string; stderr: string } {
  try {
    const stdout = execFileSync(process.execPath, [CLI, ...args], { encoding: "utf8", stdio: "pipe" });
    return { status: 0, stdout, stderr: "" };
  } catch (error) {
    const failure = error as { status?: number; stdout?: string; stderr?: string };
    return { status: failure.status ?? -1, stdout: failure.stdout ?? "", stderr: failure.stderr ?? "" };
  }
}

test("a verified receipt exits 0", () => {
  const result = run([join(FIXTURES, "WIMSE-EX-01-execution-observed.json"), "--key", KEY]);
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, /^verdict: PASS/);
});

test("an inconclusive receipt exits 2, not 1", () => {
  const result = run([join(FIXTURES, "WIMSE-A-zero-arrivals-window-open.json"), "--key", KEY]);
  assert.equal(result.status, 2, result.stdout);
  assert.match(result.stdout, /^verdict: INCONCLUSIVE/);
});

test("a rejected receipt exits 1", () => {
  const result = run([join(FIXTURES, "WIMSE-B-zero-arrivals-sealed-submission.json"), "--key", KEY]);
  assert.equal(result.status, 1, result.stdout);
});

test("a malformed document exits 65 and says why", () => {
  const directory = mkdtempSync(join(tmpdir(), "nti-verify-"));
  const path = join(directory, "duplicate.json");
  writeFileSync(path, '{"profile":"nti.wimse.interop/2","profile":"nti.wimse.interop/1"}');
  const result = run([path, "--key", KEY]);
  assert.equal(result.status, 65);
  assert.match(result.stderr, /duplicate_key/);
});

test("a usage mistake exits 64 and never 2", () => {
  const result = run([join(FIXTURES, "WIMSE-EX-01-execution-observed.json")]);
  assert.equal(result.status, 64);
  assert.match(result.stderr, /--key is required/);
});

test("an unknown option is a usage error", () => {
  const result = run(["--nonsense", join(FIXTURES, "WIMSE-EX-01-execution-observed.json"), "--key", KEY]);
  assert.equal(result.status, 64);
});

test("--json prints a report a program can read", () => {
  const result = run([join(FIXTURES, "WIMSE-EX-01-execution-observed.json"), "--key", KEY, "--json"]);
  assert.equal(result.status, 0);
  const report = JSON.parse(result.stdout) as { verdict: string; exit: number; integrity: string };
  assert.equal(report.verdict, "PASS");
  assert.equal(report.exit, 0);
  assert.equal(report.integrity, "PASS");
});

test("a key that is neither a file nor hex is a usage error", () => {
  const result = run([join(FIXTURES, "WIMSE-EX-01-execution-observed.json"), "--key", "not-a-key"]);
  assert.equal(result.status, 64);
});


test("--json records that the authorization comparison was skipped", () => {
  const result = run([
    join(REHT, "inputs/njal-c2-signed-over-mutation.json"),
    "--key",
    REHT_KEY,
    "--json",
  ]);
  assert.equal(result.status, 0, result.stderr);
  const report = JSON.parse(result.stdout) as {
    verdict: string;
    integrity: string;
    authority: string;
    authorization_status: string | null;
    authorization_comparison: string;
    authorization_comparison_basis: string;
    requires_authorized_execution: boolean;
    claims: { authorized_execution: string } | null;
  };
  assert.equal(report.verdict, "PASS");
  assert.equal(report.integrity, "PASS");
  assert.equal(report.authority, "PASS");
  assert.equal(report.claims?.authorized_execution, "not_established");
  assert.equal(report.authorization_status, "not_established");
  assert.equal(report.authorization_comparison, "skipped");
  assert.match(report.authorization_comparison_basis, /no authority object/);
  assert.equal(report.requires_authorized_execution, false);
});
