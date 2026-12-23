/**
 * Canonical bytes must match the Python producer byte for byte, or a signature
 * made on the Python side fails here for a reason that has nothing to do with
 * the receipt. The expected strings below were produced by
 * `nti_conformance.canonical.canonical_bytes` and are pasted unchanged.
 */

import assert from "node:assert/strict";
import { test } from "node:test";
import { canonicalText, pythonFloatRepr } from "../src/canonical.ts";
import { DuplicateKeyError, JsonSyntaxError, parseStrict } from "../src/json-strict.ts";

const VECTORS: Array<[string, string]> = [
  ["0", "0"],
  ["1", "1"],
  ["-1", "-1"],
  ["1.0", "1.0"],
  ["-0.0", "-0.0"],
  ["0.1", "0.1"],
  ["1.5", "1.5"],
  ["100.0", "100.0"],
  ["1e2", "100.0"],
  ["1e15", "1000000000000000.0"],
  ["1e16", "1e+16"],
  ["1e21", "1e+21"],
  ["1e-4", "0.0001"],
  ["1e-5", "1e-05"],
  ["1e-7", "1e-07"],
  ["2.5e-10", "2.5e-10"],
  ["1e-300", "1e-300"],
  ["5e-324", "5e-324"],
  ["1.7976931348623157e308", "1.7976931348623157e+308"],
  ["0.30000000000000004", "0.30000000000000004"],
  ["123456789012345678901234567890", "123456789012345678901234567890"],
  ["12345678901234567890", "12345678901234567890"],
  ["true", "true"],
  ["false", "false"],
  ["null", "null"],
  ['"hi"', '"hi"'],
  ['"\\u0001"', '"\\u0001"'],
  ['"\\u001f"', '"\\u001f"'],
  ['"é"', '"é"'],
  ['"🙂"', '"🙂"'],
  ['{"b":1,"a":2}', '{"a":2,"b":1}'],
  ['{"a":{"z":[1,2,3]},"A":[true,null]}', '{"A":[true,null],"a":{"z":[1,2,3]}}'],
  ["[]", "[]"],
  ["{}", "{}"],
  ['{"":1}', '{"":1}'],
  ['{"\\ud83d\\ude00":1,"\\uffff":2,"a":3}', '{"a":3,"\uffff":2,"😀":1}'],
  ["[1.0,2,3e2]", "[1.0,2,300.0]"],
  ["-0.000001", "-1e-06"],
];

test("canonical text matches the Python implementation", () => {
  for (const [input, expected] of VECTORS) {
    assert.equal(canonicalText(parseStrict(input)), expected, `input ${input}`);
  }
});

test("keys sort by code point, not by UTF-16 code unit", () => {
  // A surrogate pair sorts before U+FFFD as UTF-16 and after it as a code point.
  const text = canonicalText(parseStrict('{"\\uffff":1,"\\ud83d\\ude00":2}'));
  assert.ok(text.startsWith('{"\uffff"'), text);
});

test("float formatting matches Python's repr at the boundaries", () => {
  assert.equal(pythonFloatRepr(1e15), "1000000000000000.0");
  assert.equal(pythonFloatRepr(1e16), "1e+16");
  assert.equal(pythonFloatRepr(1e-4), "0.0001");
  assert.equal(pythonFloatRepr(1e-5), "1e-05");
  assert.equal(pythonFloatRepr(1.5), "1.5");
  assert.equal(pythonFloatRepr(-0), "-0.0");
});

test("integer lexemes stay integers and float lexemes stay floats", () => {
  assert.equal(canonicalText(parseStrict("1")), "1");
  assert.equal(canonicalText(parseStrict("1.0")), "1.0");
  assert.equal(canonicalText(parseStrict("1e2")), "100.0");
});

test("duplicate keys are refused rather than resolved", () => {
  assert.throws(() => parseStrict('{"decision":"Deny","decision":"Allow"}'), DuplicateKeyError);
});

test("nested duplicate keys are refused too", () => {
  assert.throws(() => parseStrict('{"a":{"b":1,"b":2}}'), DuplicateKeyError);
});

test("documents the JSON grammar forbids are refused", () => {
  for (const bad of ["01", "+1", "1.", ".5", "NaN", "Infinity", '{"a":1,}', "[1,]", "1 2", '"a\\uD800"']) {
    assert.throws(() => parseStrict(bad), JsonSyntaxError, bad);
  }
});

test("nesting deeper than the reader allows is refused, not crashed on", () => {
  const deep = "[".repeat(200) + "]".repeat(200);
  assert.throws(() => parseStrict(deep), JsonSyntaxError);
});

test("a lone low surrogate is refused because no UTF-8 canonical form exists", () => {
  assert.throws(() => parseStrict('"\\udc00"'), JsonSyntaxError);
});

test("a valid surrogate pair is accepted and encoded", () => {
  assert.equal(canonicalText(parseStrict('"\\ud83d\\ude00"')), '"😀"');
});
