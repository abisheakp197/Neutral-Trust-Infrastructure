/**
 * The TypeScript verifier against every receipt vector the repository publishes.
 *
 * Two independent checks, because they fail differently:
 *
 * 1. the expected verdicts authored in each `cases.json`, which are the ground
 *    truth the other implementations are held to;
 * 2. the Python verifier, run live when it is installed, so a divergence shows
 *    up here rather than in a customer's CI.
 */

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { parseStrict, type JsonValue } from "../src/json-strict.ts";
import { verify, type Obj, type Report } from "../src/verify.ts";

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(HERE, "../../..");
const read = (path: string) => readFileSync(path, "utf8");
const readJson = (path: string) => parseStrict(read(path)) as Obj;
const readKey = (path: string) => new Uint8Array(Buffer.from(read(path).trim(), "hex"));

function run(receiptPath: string, keyPath: string, options = {}): Report {
  return verify(read(receiptPath), readKey(keyPath), options as never);
}

const FIXTURES = join(ROOT, "packages/nti-conformance/tests/fixtures");
const NJAL = join(ROOT, "interop/external/njal-2026-12/vectors");
const AMEP = join(ROOT, "interop/amep");

test("revision 1 fixtures keep the verdicts the project published", () => {
  const key = join(FIXTURES, "WIMSE-EX-01.pub");
  const expectations: Array<[string, string, number]> = [
    ["WIMSE-EX-01-execution-observed.json", "PASS", 0],
    ["WIMSE-A-zero-arrivals-window-open.json", "INCONCLUSIVE", 2],
    ["WIMSE-B-zero-arrivals-sealed-submission.json", "FAIL", 1],
  ];
  for (const [file, verdict, exit] of expectations) {
    const report = run(join(FIXTURES, file), key);
    assert.equal(report.verdict, verdict, `${file}: ${JSON.stringify(report.undecidable)} ${JSON.stringify(report.failures)}`);
    assert.equal(report.exit, exit, file);
  }
});

const V2_SETS: Array<[string, string, string]> = [
  [join(FIXTURES, "v2"), ".", "."],
  [join(NJAL, "wimse-v2"), "receipts", "keys"],
];

for (const [directory, receiptDirectory, keyDirectory] of V2_SETS) {
  test(`revision 2 vectors agree with ${directory.replace(ROOT + "/", "")}/cases.json`, () => {
    const cases = readJson(join(directory, "cases.json")) as Obj;
    const key = join(directory, keyDirectory, "WIMSE-V2-EX-01.pub");
    for (const [name, expectation] of Object.entries(cases)) {
      if (name.startsWith("_")) continue;
      const expected = expectation as Obj;
      const report = run(join(directory, receiptDirectory, `${name}.json`), key);
      assert.equal(report.integrity, expected.integrity_verdict, `${name} integrity`);
      assert.equal(report.authority, expected.authority_verdict, `${name} authority`);
      assert.equal(report.verdict, expected.final_verdict, `${name} final: ${JSON.stringify(report.undecidable)}`);
      assert.equal(report.exit, Number((expected.exit as never as { value: number }).value ?? expected.exit), `${name} exit`);
    }
  });
}

test("revision 3 vectors agree with the njal-2026-12 cases.json", () => {
  const directory = join(NJAL, "wimse-v3");
  const cases = readJson(join(directory, "cases.json")) as Obj;
  const key = join(directory, "keys/WIMSE-V3-EX-01.pub");
  let checked = 0;
  for (const [name, expectation] of Object.entries(cases)) {
    if (name.startsWith("_")) continue;
    const expected = expectation as Obj;
    // Local-mode cases carry no trust store or state, and must be run as such:
    // supplying an empty policy would change what the anchor layer can claim.
    const options: Record<string, unknown> = { mode: String(expected.mode ?? "local") };
    if (expected.trust_store !== undefined) options.trustStore = readJson(join(directory, String(expected.trust_store)));
    if (expected.state !== undefined) options.state = readJson(join(directory, String(expected.state)));
    const report = verify(read(join(directory, String(expected.receipt))), readKey(key), options as never);
    assert.equal(report.integrity, expected.integrity_verdict, `${name} integrity`);
    assert.equal(report.authority, expected.authority_verdict, `${name} authority`);
    assert.equal(report.anchor, expected.anchor_verdict, `${name} anchor: ${JSON.stringify(report.undecidable)}`);
    assert.equal(report.clearing, expected.clearing_verdict, `${name} clearing`);
    assert.equal(report.verdict, expected.final_verdict, `${name} final`);
    checked += 1;
  }
  assert.ok(checked >= 5, `expected several cases, saw ${checked}`);
});

test("AMEP base receipts verify under the /4 rules", () => {
  const expectations: Array<[string, string]> = [
    ["receipt-never-attempted", "PASS"],
    ["receipt-revoked", "PASS"],
    ["receipt-same-operator", "PASS"],
    ["receipt-unknown", "PASS"],
  ];
  for (const [name, verdict] of expectations) {
    const report = run(join(AMEP, `receipts/${name}.json`), join(AMEP, `keys/${name}.pub`));
    assert.equal(report.verdict, verdict, `${name}: ${JSON.stringify([report.failures, report.undecidable])}`);
    assert.equal(report.exit, 0, name);
  }
});

/**
 * The command that runs the Python verifier, or null when there is none.
 *
 * A candidate is accepted only if `--help` prints the verifier's own usage. A
 * bare interpreter passes `--help` happily and then exits 2 for every vector,
 * which reads as "the two implementations disagree everywhere" when in fact
 * nothing was compared. `NTI_PYTHON_VERIFIER` therefore takes the whole
 * command, e.g. "/path/venv/bin/python -m nti_conformance.cli".
 */
function pythonVerifier(): string[] | null {
  const configured = process.env.NTI_PYTHON_VERIFIER;
  const candidates: string[][] = configured
    ? [configured.split(" ")]
    : [
        ["/tmp/ntivenv/bin/nti-conformance"],
        [process.env.PYTHON ?? "python3", "-m", "nti_conformance"],
      ];
  for (const candidate of candidates) {
    try {
      const usage = execFileSync(candidate[0]!, [...candidate.slice(1), "--help"], { stdio: "pipe" }).toString();
      if (!usage.includes("--receipt")) {
        if (configured) throw new Error(`NTI_PYTHON_VERIFIER=${configured} does not print the verifier's usage`);
        continue;
      }
      return candidate;
    } catch (error) {
      if (configured) throw error;
      continue;
    }
  }
  return null;
}

test("the Python verifier and this one agree on every vector", (t) => {
  const python = pythonVerifier();
  if (!python) {
    t.skip("no Python verifier on PATH; set NTI_PYTHON_VERIFIER to compare");
    return;
  }
  const jobs: Array<{ receipt: string; key: string; options: string[]; label: string }> = [];
  for (const file of ["WIMSE-EX-01-execution-observed", "WIMSE-A-zero-arrivals-window-open", "WIMSE-B-zero-arrivals-sealed-submission"]) {
    jobs.push({ receipt: join(FIXTURES, `${file}.json`), key: join(FIXTURES, "WIMSE-EX-01.pub"), options: [], label: file });
  }
  for (const [directory, receiptDirectory, keyDirectory] of V2_SETS) {
    for (const name of Object.keys(readJson(join(directory, "cases.json")) as Obj)) {
      if (name.startsWith("_")) continue;
      jobs.push({
        receipt: join(directory, receiptDirectory, `${name}.json`),
        key: join(directory, keyDirectory, "WIMSE-V2-EX-01.pub"),
        options: [],
        label: `${directory.replace(ROOT + "/", "")}/${name}`,
      });
    }
  }
  const v3 = join(NJAL, "wimse-v3");
  for (const [name, raw] of Object.entries(readJson(join(v3, "cases.json")) as Obj)) {
    if (name.startsWith("_")) continue;
    const expectation = raw as Obj;
    const options = ["--mode", String(expectation.mode ?? "local")];
    if (expectation.trust_store !== undefined) options.push("--trust-store", join(v3, String(expectation.trust_store)));
    if (expectation.state !== undefined) options.push("--anchor-state", join(v3, String(expectation.state)));
    jobs.push({
      receipt: join(v3, String(expectation.receipt)),
      key: join(v3, "keys/WIMSE-V3-EX-01.pub"),
      options,
      label: `wimse-v3/${name}`,
    });
  }
  for (const name of ["receipt-never-attempted", "receipt-revoked", "receipt-same-operator", "receipt-unknown"]) {
    jobs.push({ receipt: join(AMEP, `receipts/${name}.json`), key: join(AMEP, `keys/${name}.pub`), options: [], label: `amep/${name}` });
  }

  let compared = 0;
  for (const job of jobs) {
    if (!existsSync(job.receipt)) continue;
    // The exit code is the coarse agreement; the verdict, the layers and the
    // reason codes are the agreement a reader actually relies on. A layer word
    // that one implementation reports and the other does not is exactly the
    // drift this test exists to catch.
    let pythonJson: Record<string, unknown> = {};
    let pythonExit = 0;
    try {
      const output = execFileSync(
        python[0]!,
        [...python.slice(1), "--public-key", job.key, "--receipt", job.receipt, ...job.options, "--json"],
        { stdio: "pipe" },
      ).toString();
      pythonJson = JSON.parse(output) as Record<string, unknown>;
    } catch (error) {
      const failure = error as { status?: number; stdout?: Buffer };
      pythonExit = failure.status ?? 1;
      if (failure.stdout && failure.stdout.length > 0) {
        pythonJson = JSON.parse(failure.stdout.toString()) as Record<string, unknown>;
      }
    }
    const report = verify(read(job.receipt), readKey(job.key), {
      mode: job.options.includes("--mode") ? job.options[job.options.indexOf("--mode") + 1] : undefined,
      trustStore: job.options.includes("--trust-store")
        ? readJson(job.options[job.options.indexOf("--trust-store") + 1]!)
        : undefined,
      state: job.options.includes("--anchor-state")
        ? readJson(job.options[job.options.indexOf("--anchor-state") + 1]!)
        : undefined,
    } as never);
    assert.equal(report.exit, pythonExit, `${job.label}: this verifier said ${report.verdict}, Python exited ${pythonExit}`);
    if (pythonJson.final_verdict !== undefined) {
      assert.equal(report.verdict, pythonJson.final_verdict, `${job.label}: final verdict`);
      assert.equal(report.integrity, pythonJson.integrity_verdict, `${job.label}: integrity verdict`);
      assert.equal(report.authority, pythonJson.authority_verdict, `${job.label}: authority verdict`);
      assert.deepEqual(
        report.reasons,
        pythonJson.reasons ?? [],
        `${job.label}: reason codes`,
      );
    }
    compared += 1;
  }
  assert.ok(compared >= 20, `expected to compare the whole vector set, compared ${compared}`);
});
