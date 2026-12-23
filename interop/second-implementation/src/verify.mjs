#!/usr/bin/env node
// node src/verify.mjs <receipt.json> --key <public-key-hex> [--json]
// Exit code: 0 PASS, 1 FAIL, 2 INCONCLUSIVE. The same codes the Python
// conformance tool uses, so a harness can call either.

import { readFileSync } from 'node:fs';

import { CanonicalisationError, DuplicateKeyError, loadsStrict } from './canonical.mjs';
import { FAIL, INCONCLUSIVE, PASS, verifyReceipt } from './receipt.mjs';

const EXIT = { [PASS]: 0, [FAIL]: 1, [INCONCLUSIVE]: 2 };

function main(argv) {
  const args = argv.slice(2);
  const receiptPath = args.find((argument) => !argument.startsWith('--') && !isValueOfFlag(args, argument));
  const keyIndex = args.indexOf('--key');
  if (!receiptPath || keyIndex === -1) {
    process.stderr.write('usage: verify.mjs <receipt.json> --key <public-key-hex> [--json]\n');
    return 2;
  }
  const publicKeyHex = args[keyIndex + 1];
  let receipt;
  try {
    receipt = loadsStrict(readFileSync(receiptPath, 'utf8'));
  } catch (error) {
    if (error instanceof DuplicateKeyError) {
      process.stdout.write(`${JSON.stringify({ verdict: FAIL, failures: [error.message], undecidable: [] })}\n`);
      return 1;
    }
    throw error;
  }
  let result;
  try {
    result = verifyReceipt(receipt, publicKeyHex);
  } catch (error) {
    if (error instanceof CanonicalisationError) {
      result = { verdict: INCONCLUSIVE, failures: [], undecidable: [error.message] };
    } else {
      throw error;
    }
  }
  if (args.includes('--json')) {
    process.stdout.write(`${JSON.stringify(result)}\n`);
  } else {
    process.stdout.write(`${result.verdict}\n`);
    for (const reason of [...result.failures, ...result.undecidable]) {
      process.stdout.write(`  ${reason}\n`);
    }
  }
  return EXIT[result.verdict];
}


function isValueOfFlag(args, argument) {
  const position = args.indexOf(argument);
  return position > 0 && args[position - 1] === '--key';
}

process.exitCode = main(process.argv);
