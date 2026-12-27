/**
 * The eight sealed-evidence cases, read by this verifier on its own.
 *
 * `interop/uibc-eight/parity/` holds the receipt, the key and the arguments for
 * each case, so nothing here restates a fixture. What is checked is the whole
 * answer: the layers, the overall verdict, the reason codes, and the two things
 * a verdict alone cannot show -- whether the signing key was established, and
 * whether the receipt's own claim about permission was established.
 */

import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { parseStrict, type JsonValue } from "../src/json-strict.ts";
import { verify, type Obj, type Report } from "../src/verify.ts";

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(HERE, "../../..");
const CASES = join(ROOT, "interop/uibc-eight/parity");
const read = (path: string) => readFileSync(path, "utf8");
const readJson = (path: string) => parseStrict(read(path)) as Obj;
const readKey = (path: string) => new Uint8Array(Buffer.from(read(path).trim(), "hex"));

const names = readdirSync(CASES).sort();

function options(args: string[]): Record<string, unknown> {
  const parsed: Record<string, unknown> = {};
  for (let index = 0; index < args.length; index += 1) {
    const item = args[index]!;
    if (item === "--signer-key-id") parsed.signerKeyId = args[(index += 1)];
    else if (item === "--require-status-evidence") parsed.requireStatusResponse = true;
    else if (item === "--require-authorized-execution") parsed.requireAuthorizedExecution = true;
    else if (item === "--expected-payload-hash") parsed.expectedPayloadHash = args[(index += 1)];
    else throw new Error(`the case asks for ${item}, which this test does not map to an option`);
  }
  return parsed;
}

test("the case directory holds the eight cases", () => {
  assert.deepEqual(names, [
    "attacker-no-pin",
    "attacker-pinned",
    "clean-no-pin",
    "clean-pinned",
    "edited-after-sealing",
    "evidence-removed-declared",
    "self-declared-pass",
    "unsigned",
  ]);
});

for (const name of names) {
  test(`${name} answers as pinned`, () => {
    const expected = readJson(join(CASES, name, "expected.json")) as Obj;
    const report: Report = verify(
      read(join(CASES, name, "receipt.json")),
      readKey(join(CASES, name, "receipt.pub")),
      options((expected.args as JsonValue[] | undefined as string[]) ?? []) as never,
    );
    const note = `${name}: ${JSON.stringify([report.failures, report.undecidable])}`;
    assert.equal(report.integrity, expected.integrity_verdict, `${name} integrity -- ${note}`);
    assert.equal(report.authority, expected.authority_verdict, `${name} authority -- ${note}`);
    assert.equal(report.verdict, expected.final_verdict, `${name} final -- ${note}`);
    assert.equal(
      report.exit,
      Number((expected.exit as never as { value: number }).value ?? expected.exit),
      `${name} exit`,
    );
    assert.deepEqual(report.reasons, expected.reasons, `${name} reasons`);
    if (expected.signer_identity !== undefined) {
      assert.equal(
        report.claims?.dimensions.signer_identity?.state,
        expected.signer_identity,
        `${name} signer identity`,
      );
    }
    if (expected.authorization_status !== undefined) {
      assert.equal(report.authorization_status, expected.authorization_status, `${name} authorization status`);
    }
    if (expected.authority_applicable !== undefined) {
      assert.equal(report.authority_applicable, expected.authority_applicable, `${name} authority applicable`);
    }
  });
}

test("the two parties are two keys, so the attacker row differs in who signed", () => {
  const victim = readKey(join(CASES, "clean-pinned", "receipt.pub"));
  const attacker = readKey(join(CASES, "attacker-no-pin", "receipt.pub"));
  assert.notDeepEqual(Array.from(victim), Array.from(attacker));

  const attackerReceipt = read(join(CASES, "attacker-no-pin", "receipt.json"));
  assert.equal(verify(attackerReceipt, attacker).integrity, "PASS");
  const underVictim = verify(attackerReceipt, victim);
  assert.equal(underVictim.integrity, "FAIL");
  assert.equal(underVictim.verdict, "FAIL");
});

test("a base receipt that fails early still reports its dimension answers", () => {
  // The Python verifier answers these questions for the same bytes. A null here
  // would be a shape difference a caller has to guess at, not a rendering.
  const report = verify(
    read(join(CASES, "edited-after-sealing", "receipt.json")),
    readKey(join(CASES, "edited-after-sealing", "receipt.pub")),
  );
  assert.equal(report.verdict, "FAIL");
  assert.notEqual(report.claims, null);
  assert.equal(report.claims?.dimensions.receipt_integrity?.state, "contradicted");
  assert.equal(report.claims?.dimensions.signer_identity?.state, "not_established");
});
