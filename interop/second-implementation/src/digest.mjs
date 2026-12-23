#!/usr/bin/env node
// node src/digest.mjs <file.json> [--body-only]
// Prints sha256 of the canonical bytes. Used by the differential test to check
// that both implementations canonicalise a document to the same bytes.

import { readFileSync } from 'node:fs';

import { canonicalBytes, loadsStrict } from './canonical.mjs';
import { sha256Hex } from './merkle.mjs';

const [, , path, flag] = process.argv;
let value = loadsStrict(readFileSync(path, 'utf8'));
if (flag === '--body-only' && value && typeof value === 'object') {
  value = Object.fromEntries(Object.entries(value).filter(([key]) => key !== 'signature'));
}
process.stdout.write(`${sha256Hex(canonicalBytes(value))}\n`);
