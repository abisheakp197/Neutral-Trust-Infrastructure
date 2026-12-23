// Canonicalisation, written from the specification in docs/, not from the
// Python package. Where the two disagree, the differential test says so.

export class DuplicateKeyError extends Error {
  constructor(key) {
    super(`duplicate_key: JSON object repeats the key "${key}"`);
    this.name = 'DuplicateKeyError';
    this.key = key;
  }
}

export class CanonicalisationError extends Error {
  constructor(message) {
    super(message);
    this.name = 'CanonicalisationError';
  }
}

// A JSON parser that keeps every key and refuses a repeat. JSON.parse drops
// earlier duplicates, which turns {"decision":"Deny","decision":"Allow"} into
// Allow for anyone using it.
export function loadsStrict(text) {
  let index = 0;
  const fail = (message) => {
    throw new SyntaxError(`${message} at offset ${index}`);
  };
  const whitespace = () => {
    while (index < text.length && ' \t\n\r'.includes(text[index])) index += 1;
  };
  const parseValue = () => {
    whitespace();
    const character = text[index];
    if (character === '{') return parseObject();
    if (character === '[') return parseArray();
    if (character === '"') return parseString();
    if (text.startsWith('true', index)) { index += 4; return true; }
    if (text.startsWith('false', index)) { index += 5; return false; }
    if (text.startsWith('null', index)) { index += 4; return null; }
    return parseNumber();
  };
  const parseObject = () => {
    index += 1; // {
    const result = {};
    const seen = new Set();
    whitespace();
    if (text[index] === '}') { index += 1; return result; }
    for (;;) {
      whitespace();
      if (text[index] !== '"') fail('expected a key');
      const key = parseString();
      if (seen.has(key)) throw new DuplicateKeyError(key);
      seen.add(key);
      whitespace();
      if (text[index] !== ':') fail('expected a colon');
      index += 1;
      result[key] = parseValue();
      whitespace();
      if (text[index] === ',') { index += 1; continue; }
      if (text[index] === '}') { index += 1; return result; }
      fail('expected a comma or brace');
    }
  };
  const parseArray = () => {
    index += 1; // [
    const result = [];
    whitespace();
    if (text[index] === ']') { index += 1; return result; }
    for (;;) {
      result.push(parseValue());
      whitespace();
      if (text[index] === ',') { index += 1; continue; }
      if (text[index] === ']') { index += 1; return result; }
      fail('expected a comma or bracket');
    }
  };
  const parseString = () => {
    index += 1; // "
    let result = '';
    for (;;) {
      if (index >= text.length) fail('unterminated string');
      const character = text[index];
      if (character === '"') { index += 1; return result; }
      if (character !== '\\') { result += character; index += 1; continue; }
      index += 1;
      const escape = text[index];
      index += 1;
      const simple = { '"': '"', '\\': '\\', '/': '/', b: '\b', f: '\f', n: '\n', r: '\r', t: '\t' };
      if (escape in simple) { result += simple[escape]; continue; }
      if (escape === 'u') {
        const code = parseInt(text.slice(index, index + 4), 16);
        if (Number.isNaN(code)) fail('bad unicode escape');
        result += String.fromCharCode(code);
        index += 4;
        continue;
      }
      fail('unknown escape');
    }
  };
  const parseNumber = () => {
    const start = index;
    if (text[index] === '-') index += 1;
    while (index < text.length && '0123456789.eE+-'.includes(text[index])) index += 1;
    const literal = text.slice(start, index);
    if (literal === '') fail('expected a value');
    const value = Number(literal);
    if (Number.isNaN(value)) fail('bad number');
    return value;
  };

  const value = parseValue();
  whitespace();
  if (index !== text.length) fail('trailing content');
  return value;
}

// Code-point order, which is what Python's sort_keys does. JavaScript's default
// sort compares UTF-16 code units, so it orders "\u{1F600}" before "\uFFFD"
// where Python orders it after: same document, two canonical forms.
export function compareCodePoints(left, right) {
  const a = Array.from(left, (character) => character.codePointAt(0));
  const b = Array.from(right, (character) => character.codePointAt(0));
  const length = Math.min(a.length, b.length);
  for (let i = 0; i < length; i += 1) {
    if (a[i] !== b[i]) return a[i] < b[i] ? -1 : 1;
  }
  return a.length === b.length ? 0 : (a.length < b.length ? -1 : 1);
}

// Every number in a receipt must be an integer. Python writes 1.0 where
// JavaScript writes 1, and two formats for the same value is two documents.
export function canonicalBytes(value) {
  const write = (node) => {
    if (node === null) return 'null';
    if (node === true) return 'true';
    if (node === false) return 'false';
    if (typeof node === 'number') {
      if (!Number.isInteger(node)) {
        throw new CanonicalisationError(
          `non-integer number ${node}: the specification allows integers only, because ` +
          'Python and JavaScript disagree about how to write a fraction',
        );
      }
      if (!Number.isSafeInteger(node)) {
        throw new CanonicalisationError(`integer ${node} is outside the range both parsers agree on`);
      }
      return String(node);
    }
    if (typeof node === 'string') return JSON.stringify(node);
    if (Array.isArray(node)) return `[${node.map(write).join(',')}]`;
    if (typeof node === 'object') {
      const keys = Object.keys(node).sort(compareCodePoints);
      return `{${keys.map((key) => `${JSON.stringify(key)}:${write(node[key])}`).join(',')}}`;
    }
    throw new CanonicalisationError(`cannot canonicalise ${typeof node}`);
  };
  return Buffer.from(write(value), 'utf8');
}
