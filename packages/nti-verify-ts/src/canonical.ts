/**
 * Canonical bytes: the exact serialisation the signature and the Merkle leaves
 * commit to. It has to be byte-identical to the Python producer, or every
 * signature made on the other side fails here for the wrong reason.
 *
 * Three differences from `JSON.stringify` matter and are handled explicitly:
 *
 * 1. keys are sorted by code point, not by UTF-16 code unit, because Python
 *    compares `str` values by code point and the two orders disagree once
 *    surrogate pairs and the U+E000..U+FFFF range meet;
 * 2. no whitespace, ever;
 * 3. `1` and `1.0` are different documents to Python's `json`, and the reader
 *    keeps enough of the lexeme to reproduce `1` and `1.0` here as well.
 */

import { JsonNumber, type JsonValue } from "./json-strict.ts";

function compareCodePoints(left: string, right: string): number {
  const a = Array.from(left);
  const b = Array.from(right);
  const shared = Math.min(a.length, b.length);
  for (let index = 0; index < shared; index += 1) {
    const difference = (a[index]!.codePointAt(0) ?? 0) - (b[index]!.codePointAt(0) ?? 0);
    if (difference !== 0) return difference;
  }
  return a.length - b.length;
}

/** Python's `repr` for a float, which is what `json.dumps` writes. */
export function pythonFloatRepr(value: number): string {
  if (!Number.isFinite(value)) throw new Error(`float ${value} has no JSON form`);
  if (value === 0) return Object.is(value, -0) ? "-0.0" : "0.0";
  const negative = value < 0;
  const magnitude = Math.abs(value);
  const [mantissa, exponentText] = magnitude.toExponential().split("e");
  const digits = mantissa!.replace(".", "");
  const exponent = Number(exponentText);
  const sign = exponent < 0 ? "-" : "+";
  if (exponent < -4 || exponent >= 16) {
    const body = digits.length > 1 ? `${digits[0]}.${digits.slice(1)}` : digits;
    return `${negative ? "-" : ""}${body}e${sign}${Math.abs(exponent).toString().padStart(2, "0")}`;
  }
  let fixed: string;
  if (exponent >= 0) {
    if (digits.length > exponent + 1) {
      fixed = `${digits.slice(0, exponent + 1)}.${digits.slice(exponent + 1)}`;
    } else {
      fixed = digits + "0".repeat(exponent + 1 - digits.length) + ".0";
    }
  } else {
    fixed = `0.${"0".repeat(-exponent - 1)}${digits}`;
  }
  return negative ? `-${fixed}` : fixed;
}

function escapeString(value: string): string {
  let out = '"';
  for (const character of value) {
    const code = character.codePointAt(0)!;
    if (character === '"') out += '\\"';
    else if (character === "\\") out += "\\\\";
    else if (character === "\b") out += "\\b";
    else if (character === "\f") out += "\\f";
    else if (character === "\n") out += "\\n";
    else if (character === "\r") out += "\\r";
    else if (character === "\t") out += "\\t";
    else if (code < 0x20) out += `\\u${code.toString(16).padStart(4, "0")}`;
    else out += character;
  }
  return out + '"';
}

function numberText(value: JsonNumber): string {
  if (value.isInteger) return BigInt(value.raw).toString();
  return pythonFloatRepr(value.value);
}

export function canonicalText(value: JsonValue): string {
  if (value === null) return "null";
  if (value === true) return "true";
  if (value === false) return "false";
  if (typeof value === "string") return escapeString(value);
  if (value instanceof JsonNumber) return numberText(value);
  // A body assembled in code carries plain numbers rather than the parsed
  // wrapper. Rendering those as `{}` used to make such a body hash to bytes no
  // other implementation could reproduce, so they are rendered here instead.
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new TypeError(`number ${String(value)} is not finite`);
    return Number.isInteger(value) ? BigInt(value).toString() : pythonFloatRepr(value);
  }
  if (Array.isArray(value)) return `[${value.map(canonicalText).join(",")}]`;
  const keys = Object.keys(value).sort(compareCodePoints);
  return `{${keys.map((key) => `${escapeString(key)}:${canonicalText(value[key]!)}`).join(",")}}`;
}

const encoder = new TextEncoder();

export function canonicalBytes(value: JsonValue): Uint8Array {
  return encoder.encode(canonicalText(value));
}
