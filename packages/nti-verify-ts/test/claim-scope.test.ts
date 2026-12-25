/** A PASS is not automatically an authorization claim. */

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { spawnSync } from "node:child_process";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { parseStrict } from "../src/json-strict.ts";
import { PASS, verify, type Obj } from "../src/verify.ts";

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(HERE, "../../..");
const WIMSE = join(ROOT, "reports/evidence-packages/wimse-receiver-evaluation/fixtures/wimse-v3");
const read = (path: string) => readFileSync(path, "utf8");
const readJson = (path: string) => parseStrict(read(path)) as Obj;
const readKey = (path: string) => new Uint8Array(Buffer.from(read(path).trim(), "hex"));

test("an anchored WIMSE pass does not claim authorized execution", () => {
  const report = verify(read(join(WIMSE, "receipt-v3-clean.json")), readKey(join(WIMSE, "WIMSE-V3-EX-01.pub")), {
    trustStore: readJson(join(WIMSE, "trust-store.json")),
    state: readJson(join(WIMSE, "state-empty.json")),
    mode: "high-assurance",
  } as never);
  assert.equal(report.verdict, PASS);
  assert.equal(report.authorization_status, "not_established");
  assert.equal(report.requires_authorized_execution, false);
  assert.equal(report.claims!.authorized_execution, "not_established");
});

test("the text report says a PASS is not an authorization claim", () => {
  const result = spawnSync(
    "node",
    [
      join(ROOT, "packages/nti-verify-ts/src/cli.ts"),
      join(WIMSE, "receipt-v3-clean.json"),
      "--key", join(WIMSE, "WIMSE-V3-EX-01.pub"),
      "--trust-store", join(WIMSE, "trust-store.json"),
      "--anchor-state", join(WIMSE, "state-empty.json"),
      "--mode", "high-assurance",
    ],
    { encoding: "utf8" },
  );
  assert.equal(result.status, 0);
  assert.match(result.stdout, /authorized execution: not_established/);
  assert.match(result.stdout, /NOT-AN-AUTHORIZATION-CLAIM/);
});
