/**
 * The MolTrust interoperability package, answered by the TypeScript verifier.
 *
 * `interop/moltrust/` pins four questions over one verifier history, plus three
 * receiver-side cases it borrows from `interop/verifier-ordering/`. The Python
 * runner holds both implementations to those answers; this file holds the
 * TypeScript side to them inside this package's own test run, so a change to
 * either implementation fails here without needing a Python environment.
 *
 * The cases are run through the built CLI rather than through the library on
 * purpose: the CLI is what an outside reviewer is told to run, and the argument
 * names in `cases.json` are the CLI's.
 *
 * Nothing here runs MolTrust's verifier, and no result from it is asserted. The
 * only claim is that this verifier answers what the package pins.
 */

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(HERE, "../../..");
const PACKAGE = join(ROOT, "interop/moltrust");
const CLI = join(HERE, "../dist/cli.js");

const readJson = (path: string) => JSON.parse(readFileSync(path, "utf8")) as Record<string, unknown>;

interface Case {
  receipt: string;
  key: string;
  args: string[];
  verdict: string;
  exit: number;
  dimensions: Record<string, string>;
  authorized_execution?: string;
}

const built = existsSync(CLI);
const skip = built ? false : "dist/cli.js is absent; run `npm run build` first";

function run(root: string, spec: Case): { verdict: string; exit: number; dimensions: Record<string, string> } {
  const argv = [CLI, join(root, spec.receipt), "--key", join(root, spec.key), "--json"];
  for (const argument of spec.args) argv.push(argument.endsWith(".json") ? join(root, argument) : argument);
  let stdout: string;
  let exit = 0;
  try {
    stdout = execFileSync(process.execPath, argv, { encoding: "utf8", cwd: root });
  } catch (error) {
    const failed = error as { stdout?: string; status?: number };
    stdout = failed.stdout ?? "";
    exit = failed.status ?? -1;
  }
  assert.ok(stdout, `the verifier produced no report for ${spec.receipt}`);
  const report = JSON.parse(stdout) as Record<string, unknown>;
  const claims = (report.claims ?? {}) as Record<string, unknown>;
  const dimensions = (claims.dimensions ?? {}) as Record<string, { state?: string }>;
  return {
    verdict: String(report.final_verdict ?? report.verdict),
    exit,
    dimensions: Object.fromEntries(Object.keys(spec.dimensions).map((name) => [name, String(dimensions[name]?.state)])),
  };
}

// --- the four questions over one history ------------------------------------

const SCENARIO_CASES = readJson(join(PACKAGE, "cases.json")) as Record<string, Case & { _comment?: string }>;

for (const [name, spec] of Object.entries(SCENARIO_CASES)) {
  if (name.startsWith("_")) continue;
  test(`moltrust scenario: ${name}`, { skip }, () => {
    const observed = run(PACKAGE, spec);
    assert.equal(observed.verdict, spec.verdict, `expected ${spec.verdict}`);
    assert.equal(observed.exit, spec.exit);
    assert.deepEqual(observed.dimensions, spec.dimensions);
  });
}

// --- the three cases this package borrows -----------------------------------

const UPSTREAM = join(ROOT, "interop/verifier-ordering");
const UPSTREAM_IDS = ["revocation-before-decision", "decision-before-revocation", "no-verifier-evidence"];
const UPSTREAM_CASES = readJson(join(UPSTREAM, "cases.json")) as Record<string, Case>;

for (const name of UPSTREAM_IDS) {
  test(`moltrust borrows: ${name}`, { skip }, () => {
    const spec = UPSTREAM_CASES[name];
    assert.ok(spec, `${name} is not a case in the upstream package`);
    const observed = run(UPSTREAM, spec);
    assert.equal(observed.verdict, spec.verdict, `expected ${spec.verdict}`);
    assert.equal(observed.exit, spec.exit);
    assert.deepEqual(observed.dimensions, spec.dimensions);
  });
}

// --- the crosswalk is complete, and one row is a disagreement ---------------

test("every case in MolTrust's fixture class has a crosswalk row", () => {
  const crosswalk = readJson(join(PACKAGE, "crosswalk.json")) as { cases: Record<string, unknown> };
  assert.deepEqual(Object.keys(crosswalk.cases).sort(), ["C01", "C02", "C03", "C04", "R01", "R02", "R03"]);
});

test("the unbacked revocation report stays a disagreement", () => {
  const crosswalk = readJson(join(PACKAGE, "crosswalk.json")) as {
    cases: Record<string, { nti_agrees: string; nti_expected: { revocation_status: string } }>;
  };
  assert.equal(crosswalk.cases.R03?.nti_agrees, "no");
  assert.equal(crosswalk.cases.R03?.nti_expected.revocation_status, "not_established");
});

test("no AAE fixture has been copied into this repository", () => {
  const manifest = readFileSync(join(PACKAGE, "MANIFEST.sha256"), "utf8");
  for (const line of manifest.split("\n")) {
    if (!line.trim()) continue;
    const name = line.split("  ")[1] ?? "";
    assert.ok(!name.endsWith(".jws") && !name.endsWith(".jwk"), `${name} looks like an AAE artefact`);
  }
});
