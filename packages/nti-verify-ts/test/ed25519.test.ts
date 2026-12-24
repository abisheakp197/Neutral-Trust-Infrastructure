/**
 * Ed25519 in the TypeScript verifier, and the rule set that decides when it counts.
 *
 * Two claims are checked separately, because conflating them is the bug this
 * file exists to prevent: the signature over these bytes is valid, and the
 * receipt it sits in claims a post-quantum rule set that does not admit it.
 */

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { ALGORITHMS, signatureVerifies } from "../src/pqc.ts";
import { canonicalBytes } from "../src/canonical.ts";
import { parseStrict } from "../src/json-strict.ts";
import { verify } from "../src/verify.ts";

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(HERE, "../../..");
const CASE = join(ROOT, "interop/authorization-vectors/13-classical-signature-under-pq-schema");
const receiptText = readFileSync(join(CASE, "receipt.json"), "utf8");
const publicKey = new Uint8Array(Buffer.from(readFileSync(join(CASE, "receipt.pub"), "utf8").trim(), "hex"));

test("Ed25519 is registered and is not reported as post-quantum", () => {
  assert.equal(ALGORITHMS.Ed25519?.publicKeyLength, 32);
  assert.equal(ALGORITHMS.Ed25519?.signatureLength, 64);
  assert.equal(ALGORITHMS.Ed25519?.quantumSafe, false);
  assert.equal(ALGORITHMS["ML-DSA-87"]?.quantumSafe, true);
});

test("the signature over the receipt body does verify", () => {
  const parsed = parseStrict(receiptText) as Record<string, unknown>;
  const { signature, ...body } = parsed as { signature: { value: string }; [key: string]: unknown };
  assert.equal(signatureVerifies("Ed25519", publicKey, signature.value, canonicalBytes(body as never)), true);
});

test("but the post-quantum rule set does not admit it, so the receipt fails", () => {
  const report = verify(receiptText, publicKey);
  assert.equal(report.verdict, "FAIL");
  assert.equal(report.exit, 1);
  assert.ok(
    report.failures.some((item) => item.includes("not admitted by nti.receipt.pq/4")),
    `failures were ${JSON.stringify(report.failures)}`,
  );
});

test("a key of the wrong length is refused rather than thrown", () => {
  assert.equal(signatureVerifies("Ed25519", new Uint8Array(31), "00".repeat(64), new Uint8Array()), false);
  assert.equal(signatureVerifies("Ed25519", publicKey, "00".repeat(63), new Uint8Array()), false);
});

test("an unknown algorithm is not silently treated as valid", () => {
  assert.equal(signatureVerifies("Falcon-1024", publicKey, "00".repeat(64), new Uint8Array()), false);
});
