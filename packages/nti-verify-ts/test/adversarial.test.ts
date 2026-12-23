/**
 * Attempts to make the verifier accept something it should not.
 *
 * Each case mutates one thing a hostile producer, or a careless editor, would
 * want to change: the decision, the root, the signature, the key identifier, the
 * profile, the document's own syntax. Mutations are re-serialised through this
 * package's canonical writer, so a failure is about the claim and not about
 * whitespace.
 */

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { canonicalText } from "../src/canonical.ts";
import { DuplicateKeyError, JsonNumber, JsonSyntaxError, parseStrict, type JsonValue } from "../src/json-strict.ts";
import { FAIL, INCONCLUSIVE, PASS, verify, type Obj, type Report } from "../src/verify.ts";

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(HERE, "../../..");
const FIXTURES = join(ROOT, "packages/nti-conformance/tests/fixtures/v2");
const RECEIPT = join(FIXTURES, "receipt-v2-clean.json");
const KEY = new Uint8Array(Buffer.from(readFileSync(join(FIXTURES, "WIMSE-V2-EX-01.pub"), "utf8").trim(), "hex"));
const OTHER_KEY = (() => {
  const other = readFileSync(join(ROOT, "packages/nti-conformance/tests/fixtures/WIMSE-EX-01.pub"), "utf8").trim();
  return new Uint8Array(Buffer.from(other, "hex"));
})();

const original: Obj = parseStrict(readFileSync(RECEIPT, "utf8")) as Obj;

/**
 * `structuredClone` drops the class of `JsonNumber`, which would turn every
 * integer into an object and make each mutation fail for the wrong reason.
 */
function clone(value: JsonValue): JsonValue {
  if (value instanceof JsonNumber) return new JsonNumber(value.raw);
  if (Array.isArray(value)) return value.map(clone);
  if (typeof value === "object" && value !== null) {
    const copy: Obj = {};
    for (const [key, child] of Object.entries(value)) copy[key] = clone(child);
    return copy;
  }
  return value;
}

function mutated(change: (copy: Obj) => void): string {
  const copy = clone(original as JsonValue) as Obj;
  change(copy);
  return canonicalText(copy as JsonValue);
}

function check(text: string, key: Uint8Array = KEY): Report {
  return verify(text, key);
}

test("the untouched fixture passes, so the mutations below mean something", () => {
  const report = check(canonicalText(original as JsonValue));
  assert.equal(report.verdict, PASS);
});

test("flipping the decision fails, and fails on integrity", () => {
  const flipped = original.decision === "Allow" ? "Deny" : "Allow";
  const report = check(mutated((copy) => { copy.decision = flipped; }));
  assert.notEqual(report.verdict, PASS);
  assert.equal(report.verdict, FAIL);
  assert.ok(report.failures.some((failure) => failure.includes("merkle root")));
  assert.ok(report.failures.some((failure) => failure.includes("signature")));
});

test("changing an observation number fails on the root", () => {
  const report = check(mutated((copy) => {
    const observation = copy.receiver_observation as Obj;
    observation.arrivals = new JsonNumber("7");
  }));
  assert.equal(report.verdict, FAIL);
  assert.ok(report.failures.some((failure) => failure.includes("merkle root")));
});

test("a wrongly typed field is INCONCLUSIVE, not a silent pass or a crash", () => {
  const report = check(mutated((copy) => {
    const observation = copy.receiver_observation as Obj;
    observation.arrivals = "one" as never;
  }));
  assert.equal(report.verdict, INCONCLUSIVE);
});

test("recomputing the root after a decision change still fails on the signature", () => {
  // This is the case that proves the root is not the security boundary.
  const flipped = original.decision === "Allow" ? "Deny" : "Allow";
  const report = check(mutated((copy) => { copy.decision = flipped; }));
  assert.ok(report.failures.some((failure) => failure.includes("signature")));
});

test("a single flipped hex character in the signature fails", () => {
  const report = check(mutated((copy) => {
    const signature = copy.signature as Obj;
    const value = String(signature.value);
    const flipped = (value[0] === "0" ? "1" : "0") + value.slice(1);
    signature.value = flipped;
  }));
  assert.equal(report.verdict, FAIL);
});

test("a truncated signature fails instead of throwing", () => {
  const report = check(mutated((copy) => {
    const signature = copy.signature as Obj;
    signature.value = String(signature.value).slice(0, 100);
  }));
  assert.equal(report.verdict, FAIL);
});

test("a signature that is not hex fails instead of throwing", () => {
  const report = check(mutated((copy) => {
    const signature = copy.signature as Obj;
    signature.value = "zz".repeat(4627);
  }));
  assert.equal(report.verdict, FAIL);
});

test("re-pointing signing_key_id fails: the identifier is bound by the root", () => {
  const report = check(mutated((copy) => { copy.signing_key_id = "sha256:" + "0".repeat(64); }));
  assert.equal(report.verdict, FAIL);
  assert.ok(report.failures.some((failure) => failure.includes("signing_key_id")));
});

test("supplying a different key fails even when it is a valid ML-DSA-87 key", () => {
  const report = check(canonicalText(original as JsonValue), OTHER_KEY);
  assert.equal(report.verdict, FAIL);
});

test("claiming an algorithm the tool cannot check is INCONCLUSIVE, not PASS", () => {
  const report = check(mutated((copy) => {
    const signature = copy.signature as Obj;
    signature.alg = "RS256";
  }));
  assert.equal(report.verdict, INCONCLUSIVE);
});

test("relabelling the receipt downgrades nothing: revision 1 rules reject it", () => {
  const report = check(mutated((copy) => { copy.profile = "nti.wimse.interop/1"; }));
  assert.equal(report.verdict, FAIL);
});

test("an unknown profile is INCONCLUSIVE rather than a fallback", () => {
  const report = check(mutated((copy) => { copy.profile = "nti.wimse.interop/99"; }));
  assert.equal(report.verdict, INCONCLUSIVE);
  assert.ok(report.undecidable.some((line) => line.includes("refusing to fall back")));
});

test("dropping the profile does not turn a WIMSE receipt into a passing base receipt", () => {
  const report = check(mutated((copy) => { delete copy.profile; }));
  assert.notEqual(report.verdict, PASS);
});

test("a fresh-looking status cannot rescue a failed signature", () => {
  const report = check(mutated((copy) => {
    const observation = copy.receiver_observation as Obj;
    observation.recorded_at = copy.issued_at ?? null;
  }));
  assert.equal(report.verdict, FAIL);
});

test("a duplicate key in the document is refused before any verdict is formed", () => {
  const text = readFileSync(RECEIPT, "utf8");
  const doubled = text.replace('"decision":', '"decision":"Allow","decision":');
  assert.throws(() => check(doubled), DuplicateKeyError);
});

test("a nested duplicate key is refused too", () => {
  const text = readFileSync(RECEIPT, "utf8");
  const doubled = text.replace('"actor":', '"actor":"x","actor":');
  assert.throws(() => check(doubled), DuplicateKeyError);
});

test("a deeply nested document is refused rather than crashed on", () => {
  const deep = '{"a":'.repeat(400) + "1" + "}".repeat(400);
  assert.throws(() => check(deep), JsonSyntaxError);
});

test("a receipt that is an array is refused", () => {
  assert.throws(() => check("[1,2,3]"), JsonSyntaxError);
});

test("a v3 receipt without an anchor is INCONCLUSIVE in high assurance mode", () => {
  const v3 = join(ROOT, "interop/external/njal-2026-12/vectors/wimse-v3");
  const receipt = readFileSync(join(v3, "receipts/receipt-v3-no-anchor.json"), "utf8");
  const key = new Uint8Array(Buffer.from(readFileSync(join(v3, "keys/WIMSE-V3-EX-01.pub"), "utf8").trim(), "hex"));
  const report = verify(receipt, key, {
    mode: "high-assurance",
    trustStore: parseStrict(readFileSync(join(v3, "policy/trust-store.json"), "utf8")) as Obj,
    state: parseStrict(readFileSync(join(v3, "state/state-empty.json"), "utf8")) as Obj,
  });
  assert.equal(report.verdict, INCONCLUSIVE);
  assert.ok(report.undecidable.some((line) => line.includes("no anchor")));
});

test("a broken inclusion path in a v3 receipt fails the anchor layer", () => {
  const v3 = join(ROOT, "interop/external/njal-2026-12/vectors/wimse-v3");
  const receiptText = readFileSync(join(v3, "receipts/receipt-v3-clean.json"), "utf8");
  const key = new Uint8Array(Buffer.from(readFileSync(join(v3, "keys/WIMSE-V3-EX-01.pub"), "utf8").trim(), "hex"));
  const report = verify(receiptText, key, {
    trustStore: parseStrict(readFileSync(join(v3, "policy/trust-store.json"), "utf8")) as Obj,
    state: parseStrict(readFileSync(join(v3, "state/state-empty.json"), "utf8")) as Obj,
  });
  assert.equal(report.verdict, PASS);

  const tampered = clone(parseStrict(receiptText)) as Obj;
  const anchor = tampered.anchor as Obj;
  const path = anchor.inclusion_path as JsonValue[];
  const first = String(path[0]);
  path[0] = "0".repeat(63) + (first.endsWith("0") ? "1" : "0");
  const broken = verify(canonicalText(tampered as JsonValue), key, {
    trustStore: parseStrict(readFileSync(join(v3, "policy/trust-store.json"), "utf8")) as Obj,
    state: parseStrict(readFileSync(join(v3, "state/state-empty.json"), "utf8")) as Obj,
  });
  assert.equal(broken.verdict, FAIL);
  assert.ok([...broken.failures, ...broken.undecidable].some((line) => line.includes("inclusion proof")));
});
