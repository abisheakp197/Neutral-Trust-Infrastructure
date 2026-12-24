/**
 * RFC 8785 JSON Canonicalization Scheme, kept apart from NTI's own canonical form.
 *
 * `canonical.ts` reproduces what the Python producer writes: keys by code point,
 * Python's `repr` for floats. That is the form every NTI receipt commits to, and
 * changing it would invalidate the receipts and roots already published.
 *
 * This module is the other form. It is what a producer that says "JCS" means, and
 * it is what a consumer whose format is JCS (Creduent signs this way) has to be
 * checked against. The two agree on integers and short strings and disagree on
 * floats, on key order for astral characters, and on `-0`.
 *
 * JavaScript is the reference for the number rule, so the work here is smaller
 * than it looks: `String(number)` is ECMAScript's `Number::toString`, which is
 * exactly what RFC 8785 section 3.2.2.3 adopts by reference. The parts that need
 * writing are the string rules (lone surrogates are not valid Unicode and are
 * refused rather than escaped) and the UTF-16 key order (`sort()`, which is the
 * language default, and not `compareCodePoints` from `canonical.ts`).
 */

import { JsonNumber, type JsonValue } from "./json-strict.ts";

export class NotJcs extends Error {
  constructor(message: string) {
    super(message);
    this.name = "NotJcs";
  }
}

const LONE_SURROGATE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;

function escapeString(value: string): string {
  if (LONE_SURROGATE.test(value)) {
    throw new NotJcs(`lone surrogate in ${JSON.stringify(value)}: not valid Unicode`);
  }
  let out = '"';
  for (const character of value) {
    const code = character.codePointAt(0)!;
    switch (character) {
      case '"':
        out += '\\"';
        break;
      case "\\":
        out += "\\\\";
        break;
      case "\b":
        out += "\\b";
        break;
      case "\f":
        out += "\\f";
        break;
      case "\n":
        out += "\\n";
        break;
      case "\r":
        out += "\\r";
        break;
      case "\t":
        out += "\\t";
        break;
      default:
        out += code < 0x20 ? `\\u${code.toString(16).padStart(4, "0")}` : character;
    }
  }
  return `${out}"`;
}

export function formatNumber(value: number): string {
  if (!Number.isFinite(value)) throw new NotJcs(`${value} has no JSON form`);
  // `String` is ECMAScript's Number::toString: 1e21 is "1e+21", 1e-7 is "1e-7",
  // -0 is "0", and 2.0 is "2". No further work is required, and re-implementing
  // it here would only create somewhere for the two to disagree.
  return String(value);
}

export function dumps(value: JsonValue): string {
  if (value === null) return "null";
  if (value === true) return "true";
  if (value === false) return "false";
  if (typeof value === "string") return escapeString(value);
  if (typeof value === "number") return formatNumber(value);
  // The strict reader keeps the lexeme so NTI's form can reproduce `1.0`. JCS
  // writes the value instead, which is why `2.0` becomes `2` here and stays
  // `2.0` in `canonical.ts`.
  if (value instanceof JsonNumber) {
    // `value.value` is already rounded to the nearest double, so an integer
    // lexeme that a double cannot hold would be rewritten silently: a signature
    // made over `9007199254740993` would be checked against `…992`. Refusing is
    // the only answer that does not change the document.
    if (value.isInteger && BigInt(value.raw) !== BigInt(Math.trunc(value.value))) {
      throw new NotJcs(
        `integer ${value.raw} is not exactly representable as an IEEE-754 double. RFC 8785 ` +
          "canonicalises the double, so this value cannot be written without changing it: " +
          "a reader would parse back a different number. Use a string to keep the digits, " +
          "or a float to accept the rounding.",
      );
    }
    return formatNumber(value.value);
  }
  if (Array.isArray(value)) return `[${value.map((item) => dumps(item)).join(",")}]`;
  if (typeof value === "object") {
    const keys = Object.keys(value as Record<string, JsonValue>).sort();
    const parts = keys.map((key) => `${escapeString(key)}:${dumps((value as Record<string, JsonValue>)[key]!)}`);
    return `{${parts.join(",")}}`;
  }
  throw new NotJcs(`${typeof value} has no JSON representation`);
}

export function canonicalize(value: JsonValue): Uint8Array {
  return new TextEncoder().encode(dumps(value));
}
