#!/usr/bin/env node
/**
 * Command line wrapper around verify(). Same exit codes as the Python verifier,
 * so a CI gate can swap one for the other without changing what it means:
 *
 *   0 PASS, 1 FAIL, 2 INCONCLUSIVE, 64 usage, 65 malformed input
 */

import { readFileSync } from "node:fs";
import { parseStrict } from "./json-strict.ts";
import { DuplicateKeyError, JsonSyntaxError, EXIT_MALFORMED, EXIT_USAGE, VERSION, verify } from "./verify.ts";

function usage(message?: string): never {
  if (message) process.stderr.write(`nti-verify: ${message}\n`);
  process.stderr.write(
    "usage: nti-verify <receipt.json> --key <hex|file>\n" +
      "       [--profile nti.wimse.interop/3] [--max-status-age 300]\n" +
      "       [--mode local|high-assurance] [--trust-store file] [--anchor-state file] [--json]\n" +
    "       [--version]\n",
  );
  process.exit(EXIT_USAGE);
}

function readKey(value: string): Uint8Array {
  let text: string;
  try {
    const raw = readFileSync(value);
    text = raw.toString("utf8").trim();
    if (!/^[0-9a-fA-F]+$/.test(text)) return new Uint8Array(raw);
  } catch {
    text = value.trim();
  }
  if (!/^[0-9a-fA-F]+$/.test(text) || text.length % 2 !== 0) {
    process.stderr.write("nti-verify: the key is neither a readable file nor a hex string\n");
    process.exit(EXIT_USAGE);
  }
  return new Uint8Array(Buffer.from(text, "hex"));
}

function readJsonFile(path: string): string {
  try {
    return readFileSync(path, "utf8");
  } catch (error) {
    process.stderr.write(`nti-verify: cannot read ${path}: ${String(error)}\n`);
    process.exit(EXIT_USAGE);
  }
}

function main(argv: string[]): number {
  const positional: string[] = [];
  let key: string | undefined;
  let profile: string | undefined;
  let maxStatusAge: number | undefined;
  let mode: string | undefined;
  let trustStore: string | undefined;
  let anchorState: string | undefined;
  let json = false;

  for (let index = 0; index < argv.length; index += 1) {
    const argument = argv[index]!;
    const next = () => {
      const value = argv[index + 1];
      if (value === undefined) usage(`${argument} needs a value`);
      index += 1;
      return value;
    };
    switch (argument) {
      case "--key":
        key = next();
        break;
      case "--profile":
        profile = next();
        break;
      case "--max-status-age":
        maxStatusAge = Number(next());
        if (!Number.isInteger(maxStatusAge)) usage("--max-status-age needs an integer");
        break;
      case "--mode":
        mode = next();
        break;
      case "--trust-store":
        trustStore = next();
        break;
      case "--anchor-state":
        anchorState = next();
        break;
      case "--json":
        json = true;
        break;
      case "-h":
      case "--help":
        usage();
        break;
      case "--version":
        process.stdout.write(`${VERSION}\n`);
        process.exit(0);
        break;
      default:
        if (argument.startsWith("--")) usage(`unknown option ${argument}`);
        positional.push(argument);
    }
  }

  if (positional.length !== 1) usage("one receipt path is required");
  if (!key) usage("--key is required");

  const options: Parameters<typeof verify>[2] = { profile, maxStatusAgeSeconds: maxStatusAge, mode };
  if (trustStore) options.trustStore = parseStrict(readJsonFile(trustStore)) as never;
  if (anchorState) options.state = parseStrict(readJsonFile(anchorState)) as never;

  try {
    const report = verify(readJsonFile(positional[0]!), readKey(key), options);
    if (json) {
      process.stdout.write(JSON.stringify(report, null, 2) + "\n");
    } else {
      const lines = [
        `verdict: ${report.verdict}`,
        `  integrity: ${report.integrity}`,
        `  authority: ${report.authority}`,
      ];
      if (report.anchor !== null) lines.push(`  anchor: ${report.anchor}`);
      if (report.clearing !== null) lines.push(`  clearing: ${report.clearing}`);
      for (const failure of report.failures) lines.push(`  failure: ${failure}`);
      for (const unknown of report.undecidable) lines.push(`  undecidable: ${unknown}`);
      for (const note of report.notes) lines.push(`  note: ${note}`);
      process.stdout.write(lines.join("\n") + "\n");
    }
    return report.exit;
  } catch (error) {
    if (error instanceof DuplicateKeyError || error instanceof JsonSyntaxError) {
      process.stderr.write(`nti-verify: ${error.message}\n`);
      return EXIT_MALFORMED;
    }
    throw error;
  }
}

process.exit(main(process.argv.slice(2)));
