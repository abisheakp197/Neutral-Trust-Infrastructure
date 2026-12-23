/**
 * A strict JSON reader, because `JSON.parse` is not a reader a verifier can use.
 *
 * `JSON.parse` keeps the last of two duplicate keys and throws away the first.
 * A receipt written as `{"decision":"Deny","decision":"Allow"}` therefore means
 * Deny to a reader that keeps the first and Allow to every reader that keeps the
 * last, and a verifier built on `JSON.parse` reports whatever its attacker
 * chose. This reader refuses the document instead.
 *
 * Numbers are kept as `JsonNumber` so canonicalisation can tell `1` from `1.0`,
 * which Python's `json` does and JavaScript otherwise cannot. The value is
 * wrapped rather than copied into a parallel map so a caller cannot forget it
 * exists: every access goes through `num()` or a canonicaliser.
 */

export class DuplicateKeyError extends Error {
  key: string;
  constructor(key: string) {
    super(`duplicate_key: JSON object repeats the key "${key}"`);
    this.key = key;
    this.name = "DuplicateKeyError";
  }
}

export class JsonSyntaxError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "JsonSyntaxError";
  }
}

export class JsonNumber {
  readonly raw: string;
  readonly isInteger: boolean;
  readonly value: number;
  constructor(raw: string) {
    this.raw = raw;
    this.isInteger = !raw.includes(".") && !raw.includes("e") && !raw.includes("E");
    this.value = Number(raw);
    if (!Number.isFinite(this.value)) {
      // Python's json accepts NaN/Infinity; the JSON grammar does not, and a
      // receipt carrying them is not a document two parsers can agree on.
      throw new JsonSyntaxError(`number ${raw} is not a finite JSON number`);
    }
  }
}

export type JsonValue = null | boolean | string | JsonNumber | JsonValue[] | { [key: string]: JsonValue };

const MAX_DEPTH = 128;

class Reader {
  private index = 0;
  private readonly text: string;

  constructor(text: string) {
    this.text = text;
  }

  parse(): JsonValue {
    this.skipWhitespace();
    const value = this.value(0);
    this.skipWhitespace();
    if (this.index !== this.text.length) {
      throw new JsonSyntaxError(`trailing content at offset ${this.index}`);
    }
    return value;
  }

  private error(message: string): never {
    throw new JsonSyntaxError(`${message} at offset ${this.index}`);
  }

  private skipWhitespace() {
    while (this.index < this.text.length) {
      const code = this.text.charCodeAt(this.index);
      if (code === 0x20 || code === 0x09 || code === 0x0a || code === 0x0d) {
        this.index += 1;
      } else {
        return;
      }
    }
  }

  private value(depth: number): JsonValue {
    if (depth > MAX_DEPTH) this.error(`document nests deeper than ${MAX_DEPTH} levels`);
    const character = this.text[this.index];
    if (character === undefined) this.error("unexpected end of input");
    switch (character) {
      case "{":
        return this.object(depth);
      case "[":
        return this.array(depth);
      case '"':
        return this.string();
      case "t":
        this.literal("true");
        return true;
      case "f":
        this.literal("false");
        return false;
      case "n":
        this.literal("null");
        return null;
      default:
        if (character === "-" || (character >= "0" && character <= "9")) return this.number();
        this.error(`unexpected character ${JSON.stringify(character)}`);
    }
  }

  private literal(word: string) {
    if (this.text.slice(this.index, this.index + word.length) !== word) {
      this.error(`expected ${word}`);
    }
    this.index += word.length;
  }

  private object(depth: number): { [key: string]: JsonValue } {
    this.index += 1;
    const result: { [key: string]: JsonValue } = {};
    const seen = new Set<string>();
    this.skipWhitespace();
    if (this.text[this.index] === "}") {
      this.index += 1;
      return result;
    }
    for (;;) {
      this.skipWhitespace();
      if (this.text[this.index] !== '"') this.error("expected a string key");
      const key = this.string();
      if (seen.has(key)) throw new DuplicateKeyError(key);
      seen.add(key);
      this.skipWhitespace();
      if (this.text[this.index] !== ":") this.error("expected ':'");
      this.index += 1;
      this.skipWhitespace();
      result[key] = this.value(depth + 1);
      this.skipWhitespace();
      const next = this.text[this.index];
      if (next === ",") {
        this.index += 1;
        continue;
      }
      if (next === "}") {
        this.index += 1;
        return result;
      }
      this.error("expected ',' or '}'");
    }
  }

  private array(depth: number): JsonValue[] {
    this.index += 1;
    const result: JsonValue[] = [];
    this.skipWhitespace();
    if (this.text[this.index] === "]") {
      this.index += 1;
      return result;
    }
    for (;;) {
      this.skipWhitespace();
      result.push(this.value(depth + 1));
      this.skipWhitespace();
      const next = this.text[this.index];
      if (next === ",") {
        this.index += 1;
        continue;
      }
      if (next === "]") {
        this.index += 1;
        return result;
      }
      this.error("expected ',' or ']'");
    }
  }

  private string(): string {
    this.index += 1;
    let out = "";
    for (;;) {
      const character = this.text[this.index];
      if (character === undefined) this.error("unterminated string");
      if (character === '"') {
        this.index += 1;
        return out;
      }
      if (character === "\\") {
        const escape = this.text[this.index + 1];
        this.index += 2;
        switch (escape) {
          case '"':
            out += '"';
            break;
          case "\\":
            out += "\\";
            break;
          case "/":
            out += "/";
            break;
          case "b":
            out += "\b";
            break;
          case "f":
            out += "\f";
            break;
          case "n":
            out += "\n";
            break;
          case "r":
            out += "\r";
            break;
          case "t":
            out += "\t";
            break;
          case "u": {
            const hex = this.text.slice(this.index, this.index + 4);
            if (!/^[0-9a-fA-F]{4}$/.test(hex)) this.error("bad \\u escape");
            const code = parseInt(hex, 16);
            this.index += 4;
            if (code >= 0xd800 && code <= 0xdbff) {
              const low = this.text.slice(this.index, this.index + 6);
              if (!/^\\u[0-9a-fA-F]{4}$/.test(low)) this.error("lone high surrogate");
              const lowCode = parseInt(low.slice(2), 16);
              if (lowCode < 0xdc00 || lowCode > 0xdfff) this.error("lone high surrogate");
              this.index += 6;
              out += String.fromCharCode(code, lowCode);
            } else if (code >= 0xdc00 && code <= 0xdfff) {
              // Python's json accepts a lone low surrogate and then fails to
              // encode it as UTF-8, so no canonical body exists for such a
              // document. Refusing it here is the only reading both sides share.
              this.error("lone low surrogate");
            } else {
              out += String.fromCharCode(code);
            }
            break;
          }
          default:
            this.error("unknown escape");
        }
        continue;
      }
      const code = character.charCodeAt(0);
      if (code < 0x20) this.error("control character in string");
      out += character;
      this.index += 1;
    }
  }

  private number(): JsonNumber {
    const start = this.index;
    // charAt returns "" past the end, and "" fails every digit comparison here,
    // which keeps the bounds checks in one place instead of eighteen.
    const at = (offset = 0) => this.text.charAt(this.index + offset);
    const digit = (offset = 0) => at(offset) >= "0" && at(offset) <= "9";

    if (at() === "-") this.index += 1;
    if (at() === "0") {
      this.index += 1;
      if (digit()) this.error("leading zero");
    } else if (at() >= "1" && at() <= "9") {
      while (digit()) this.index += 1;
    } else {
      this.error("expected a digit");
    }
    if (at() === ".") {
      this.index += 1;
      if (!digit()) this.error("expected a digit after '.'");
      while (digit()) this.index += 1;
    }
    if (at() === "e" || at() === "E") {
      this.index += 1;
      if (at() === "+" || at() === "-") this.index += 1;
      if (!digit()) this.error("expected a digit in the exponent");
      while (digit()) this.index += 1;
    }
    return new JsonNumber(this.text.slice(start, this.index));
  }
}

export function parseStrict(text: string): JsonValue {
  return new Reader(text).parse();
}

/** The number a comparison needs, or undefined when the value is not one. */
export function num(value: JsonValue | undefined): number | undefined {
  return value instanceof JsonNumber ? value.value : undefined;
}

export function isIntegerValue(value: JsonValue | undefined): boolean {
  return value instanceof JsonNumber && value.isInteger;
}
