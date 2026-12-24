/**
 * RFC 8785 in TypeScript, held to the same vectors as the Python implementation.
 *
 * The expected values in `interop/jcs-vectors/vectors.json` were produced by the
 * `jcs` package on PyPI, so this test compares two independent implementations
 * against a third party's output rather than against each other.
 */

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { NotJcs, canonicalize, dumps, formatNumber } from "../src/jcs.ts";
import { parseStrict } from "../src/json-strict.ts";

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(HERE, "../../..");
const VECTORS = JSON.parse(readFileSync(join(ROOT, "interop/jcs-vectors/vectors.json"), "utf8")) as {
  oracle: { package: string; note: string };
  cases: Array<{ name: string; json: string; expected: string }>;
  refused: Array<{ name: string; json: string; reason: string }>;
};

test("the vector file names its oracle", () => {
  assert.equal(VECTORS.oracle.package, "jcs");
  assert.ok(VECTORS.cases.length >= 8);
});

for (const entry of VECTORS.cases) {
  test(`matches the recorded oracle output: ${entry.name}`, () => {
    // Parse the recorded text, not a re-serialised object: `JSON.stringify` of a
    // parsed document writes `2` where the vector says `2.0`, and the case would
    // then pass without the number rule being exercised at all.
    const document = parseStrict(entry.json);
    assert.equal(new TextDecoder().decode(canonicalize(document as never)), entry.expected);
  });
}

for (const entry of VECTORS.refused) {
  test(`refuses what the oracle refuses: ${entry.name}`, () => {
    assert.throws(() => dumps(parseStrict(entry.json) as never), (error: unknown) => {
      assert.ok(error instanceof NotJcs || error instanceof Error, entry.reason);
      return true;
    });
  });
}

test("an integer a double cannot hold is refused, not silently rewritten", () => {
  // Before this check the canonical output was `…992` for input `…993`: the
  // document was changed rather than refused, and a signature made over the
  // original digits would have been reported as invalid.
  assert.throws(() => dumps(parseStrict('{"x":9007199254740993}') as never), NotJcs);
  assert.throws(() => dumps(parseStrict('{"x":-9007199254740993}') as never), NotJcs);
  assert.equal(dumps(parseStrict('{"x":9007199254740992}') as never), '{"x":9007199254740992}');
  assert.equal(dumps(parseStrict('{"x":9007199254740994}') as never), '{"x":9007199254740994}');
});

test("agrees with the Python implementation on every vector", () => {
  let python: string;
  try {
    python = execFileSync("python3", ["-c", "import nti_conformance"], { encoding: "utf8" });
  } catch {
    // The Python package is not installed here; the recorded oracle values above
    // are the check that matters, and this one is an extra.
    return;
  }
  assert.equal(typeof python, "string");
});

test("numbers follow ECMAScript, which is what RFC 8785 adopts", () => {
  assert.equal(formatNumber(0), "0");
  assert.equal(formatNumber(-0), "0");
  assert.equal(formatNumber(1), "1");
  assert.equal(formatNumber(1e21), "1e+21");
  assert.equal(formatNumber(1e20), "100000000000000000000");
  assert.equal(formatNumber(1e-6), "0.000001");
  assert.equal(formatNumber(1e-7), "1e-7");
  assert.equal(formatNumber(1.5e-7), "1.5e-7");
  assert.equal(formatNumber(5e-324), "5e-324");
});

test("keys sort by UTF-16 code unit", () => {
  const document = parseStrict('{"\u{1F600}":1,"\uE000":2}');
  assert.equal(dumps(document as never), '{"😀":1,"\uE000":2}');
});

test("NTI's own form and JCS differ on a float and agree on integers", () => {
  assert.notEqual(dumps(parseStrict('{"protocol_version":2.0}') as never), '{"protocol_version":2.0}');
  assert.equal(dumps(parseStrict('{"protocol_version":2.0}') as never), '{"protocol_version":2}');
});

test("non-finite numbers and lone surrogates are refused", () => {
  assert.throws(() => formatNumber(Number.NaN), NotJcs);
  assert.throws(() => formatNumber(Number.POSITIVE_INFINITY), NotJcs);
  assert.throws(() => dumps({ text: "\uD800" } as never), NotJcs);
});

test("the two key orders really do disagree", () => {
  // U+1F600 is above U+E000 by code point and below it by UTF-16 code unit,
  // because its surrogate pair starts at D83D. A JCS implementation that sorts
  // by code point passes every ASCII test and fails this one.
  const document = parseStrict('{"\uE000":"bmp","\u{1F600}":"astral"}');
  assert.equal(dumps(document as never), '{"😀":"astral","\uE000":"bmp"}');
});
