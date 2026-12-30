#!/usr/bin/env node
/**
 * `nti-promptness`: measure how long a verifier held a revocation.
 *
 * The same flags and the same exit codes as `nti-promptness` in Python, so the
 * interoperability suite can run both implementations over one case file:
 *
 *   0 within, 1 exceeded, 2 not_evaluable, 3 bound_unset, 64 usage, 65 unreadable
 *
 * `2` and `3` are answers, not failures of the tool: they are what a receiver
 * must see when the evidence cannot support a claim.
 */

import { readFileSync } from "node:fs";

import * as ordering from "./ordering.ts";
import { signatureVerifies } from "./pqc.ts";
import * as applied from "./revocation-applied.ts";
import * as promptness from "./promptness.ts";

const EXIT_WITHIN = 0;
const EXIT_EXCEEDED = 1;
const EXIT_NOT_EVALUABLE = 2;
const EXIT_BOUND_UNSET = 3;
const EXIT_USAGE = 64;
const EXIT_IO = 65;

const EXIT_CODES: Record<string, number> = {
  [promptness.WITHIN]: EXIT_WITHIN,
  [promptness.EXCEEDED]: EXIT_EXCEEDED,
  [promptness.NOT_EVALUABLE]: EXIT_NOT_EVALUABLE,
  [promptness.BOUND_UNSET]: EXIT_BOUND_UNSET,
};

function usage(message?: string): never {
  if (message) process.stderr.write(`nti-promptness: ${message}\n`);
  process.stderr.write(
    "usage: nti-promptness [--receipt file]... [--application file]...\n" +
      "       [--profile file] [--verifier-key hex|file] [--keyring file]\n" +
      "       [--membership file] [--received-commit file] [--applied-commit file]\n" +
      "       [--authority-state file] [--expected-verifier-id ID]\n" +
      "       [--expected-logical-verifier-id ID] [--json]\n",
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
    process.stderr.write("nti-promptness: the key is neither a readable file nor a hex string\n");
    process.exit(EXIT_USAGE);
  }
  return new Uint8Array(Buffer.from(text, "hex"));
}

function readJson(path: string): Record<string, unknown> {
  return JSON.parse(readFileSync(path, "utf8")) as Record<string, unknown>;
}

function main(argv: string[]): number {
  const receipts: string[] = [];
  const applications: string[] = [];
  let profilePath: string | null = null;
  let verifierKeyPath: string | null = null;
  let keyringPath: string | null = null;
  let membershipPath: string | null = null;
  let receivedCommitPath: string | null = null;
  let appliedCommitPath: string | null = null;
  let authorityStatePath: string | null = null;
  let expectedVerifierId: string | null = null;
  let expectedLogicalVerifierId: string | null = null;
  let json = false;

  for (let index = 0; index < argv.length; index += 1) {
    const flag = argv[index] as string;
    const value = (): string => {
      const next = argv[index + 1];
      if (next === undefined) usage(`${flag} needs a value`);
      index += 1;
      return next as string;
    };
    switch (flag) {
      case "--receipt":
        receipts.push(value());
        break;
      case "--application":
        applications.push(value());
        break;
      case "--profile":
        profilePath = value();
        break;
      case "--verifier-key":
        verifierKeyPath = value();
        break;
      case "--keyring":
        keyringPath = value();
        break;
      case "--membership":
        membershipPath = value();
        break;
      case "--received-commit":
        receivedCommitPath = value();
        break;
      case "--applied-commit":
        appliedCommitPath = value();
        break;
      case "--authority-state":
        authorityStatePath = value();
        break;
      case "--expected-verifier-id":
        expectedVerifierId = value();
        break;
      case "--expected-logical-verifier-id":
        expectedLogicalVerifierId = value();
        break;
      case "--json":
        json = true;
        break;
      case "--help":
      case "-h":
        usage();
        break;
      default:
        usage(`unknown argument ${JSON.stringify(flag)}`);
    }
  }

  if (receipts.length === 0 && applications.length === 0) {
    usage("give at least one --receipt or --application");
  }

  const keys: Record<string, Uint8Array> = {};
  let statusRecord: Record<string, unknown> | null = null;
  let membership: ordering.Membership | null = null;
  let receivedCommit: Record<string, unknown> | null = null;
  let appliedCommit: Record<string, unknown> | null = null;
  let profileDocument: Record<string, unknown> | null = null;
  let publicKey: Uint8Array | null = null;
  let receiptDocuments: Record<string, unknown>[];
  let applicationDocuments: Record<string, unknown>[];

  try {
    if (keyringPath !== null) {
      const document = readJson(keyringPath);
      for (const entry of (document.keys as Array<Record<string, unknown>>) ?? []) {
        const id = entry.key_id;
        const value = entry.public_key;
        if (typeof id === "string" && typeof value === "string") {
          keys[id] = new Uint8Array(Buffer.from(value, "hex"));
        }
      }
    }
    if (verifierKeyPath !== null) publicKey = readKey(verifierKeyPath);
    if (authorityStatePath !== null) statusRecord = readJson(authorityStatePath);
    if (membershipPath !== null) membership = ordering.loadMembership(readJson(membershipPath));
    if (receivedCommitPath !== null) receivedCommit = readJson(receivedCommitPath);
    if (appliedCommitPath !== null) appliedCommit = readJson(appliedCommitPath);
    if (profilePath !== null) profileDocument = readJson(profilePath);
    receiptDocuments = receipts.map(readJson);
    applicationDocuments = applications.map(readJson);
  } catch (error) {
    process.stderr.write(`nti-promptness: ${(error as Error).message}\n`);
    return EXIT_IO;
  }

  const profile = promptness.loadProfile(profileDocument);
  const receipt = promptness.loadReceipts(receiptDocuments, signatureVerifies, {
    keys,
    publicKey,
    expectedVerifierId,
    expectedLogicalVerifierId,
    statusRecord,
  });
  const application = applied.loadApplication(applicationDocuments, signatureVerifies, {
    keys,
    publicKey,
    expectedVerifierId,
    statusRecord,
  });

  if (membership !== null) {
    for (const [record, commit, kind] of [
      [receipt, receivedCommit, ordering.KIND_REVOCATION_RECEIVED],
      [application, appliedCommit, ordering.KIND_REVOCATION_APPLIED],
    ] as Array<[promptness.Receipt | applied.OrderedApplication, Record<string, unknown> | null, string]>) {
      if (commit === null || record.document === null || !record.verified) continue;
      const bound = promptness.bindCommit(
        record.document as Record<string, unknown>,
        kind,
        commit,
        membership,
        keys,
      );
      record.commit = bound.commit;
      record.commitOk = bound.problem === null;
      record.commitWhy = bound.problem ?? "the commit verifies against the receiver's membership";
    }
  }

  const answer = promptness.evaluate(receipt, application, profile, {
    receivedCommit: receipt.commit,
    appliedCommit: application.commit,
    membership,
    keys,
  });
  const document = promptness.report(answer);

  if (json) {
    process.stdout.write(JSON.stringify(document, null, 1) + "\n");
  } else {
    const bound = answer.maximumSeconds;
    process.stdout.write(`promptness: ${answer.result}\n`);
    if (answer.elapsedSeconds !== null) {
      process.stdout.write(
        `  interval: ${answer.elapsedLower}s .. ${answer.elapsedUpper}s (measured ${answer.elapsedSeconds}s)\n`,
      );
    }
    process.stdout.write(`  maximum:  ${bound === null ? "none defined" : `${bound}s`}\n`);
    for (const name of promptness.DIMENSIONS) {
      const claim = answer.claims[name];
      if (claim === undefined) continue;
      process.stdout.write(`  ${name}: ${claim.state}\n    ${claim.basis}\n`);
    }
    for (const reason of answer.reasons) process.stdout.write(`  reason: ${reason}\n`);
  }
  return EXIT_CODES[answer.result] ?? EXIT_NOT_EVALUABLE;
}

process.exit(main(process.argv.slice(2)));
