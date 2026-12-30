#!/usr/bin/env node
/**
 * Command line wrapper around verify(). Same exit codes as the Python verifier,
 * so a CI gate can swap one for the other without changing what it means:
 *
 *   0 PASS, 1 FAIL, 2 INCONCLUSIVE, 64 usage, 65 malformed input
 */

import { readFileSync } from "node:fs";
import {
  AuthorityStateLookupError,
  DEFAULT_LOOKUP_MAX_BYTES,
  DEFAULT_LOOKUP_TIMEOUT_MS,
  InvalidAuthorityStateUrl,
  fetchAuthorityStateText,
} from "./authority-state-lookup.ts";
import { parseStrict } from "./json-strict.ts";
import { sha256Hex } from "./merkle.ts";
import { parseInstant } from "./authorization.ts";
import { DuplicateKeyError, JsonSyntaxError, EXIT_MALFORMED, EXIT_USAGE, VERSION, verify } from "./verify.ts";

function usage(message?: string): never {
  if (message) process.stderr.write(`nti-verify: ${message}\n`);
  process.stderr.write(
    "usage: nti-verify <receipt.json> --key <hex|file>\n" +
      "       [--profile nti.wimse.interop/3] [--max-status-age 300]\n" +
      "       [--mode local|high-assurance] [--trust-store file] [--anchor-state file] [--json]\n" +
      "       [--keyring file] [--authorizer-key hex|file] [--policy-file file]\n" +
      "       [--admission file] [--authority-state file]... [--authority-state-url URL]...\n" +
      "       [--revocation-application file]... [--revocation-application-key key]\n" +
      "       [--revocation-verifier-id ID]\n" +
      "       [--require-append-only-revocation] [--authority-publication file]\n" +
      "       [--authority-publication-url URL] [--authority-publication-key key]\n" +
      "       [--authority-publication-log-id LOG]\n" +
      "       [--policy NAME] [--evaluate-at RFC3339] [--signer-key-id sha256:...]\n" +
      "       [--expected-payload-hash sha256:...] [--max-delegation-depth N]\n" +
      "       [--require-authorized-execution] [--status-evidence file]\n" +
      "       [--status-evidence-key key] [--status-source ID] [--require-status-evidence]\n" +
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

async function main(argv: string[]): Promise<number> {
  const positional: string[] = [];
  let key: string | undefined;
  let profile: string | undefined;
  let maxStatusAge: number | undefined;
  let mode: string | undefined;
  let trustStore: string | undefined;
  let anchorState: string | undefined;
  let keyring: string | undefined;
  let authorizerKey: string | undefined;
  let revocationApplicationKey: string | undefined;
  let revocationVerifierId: string | undefined;
  let policyFile: string | undefined;
  let admission: string | undefined;
  const authorityStates: string[] = [];
  const revocationApplications: string[] = [];
  let revocationCommit: string | undefined;
  let decisionCommit: string | undefined;
  let verifierMembership: string | undefined;
  let verifierCheckpointPath: string | undefined;
  let requireVerifierOrdering = false;
  const authorityStateUrls: string[] = [];
  let policy: string | undefined;
  let evaluateAt: string | undefined;
  let signerKeyId: string | undefined;
  let expectedPayloadHash: string | undefined;
  let maxDepth: number | undefined;
  let authorityStateTimeoutMs = DEFAULT_LOOKUP_TIMEOUT_MS;
  let authorityStateMaxBytes = DEFAULT_LOOKUP_MAX_BYTES;
  let authorityPublication: string | undefined;
  let authorityPublicationUrl: string | undefined;
  let authorityPublicationKey: string | undefined;
  let authorityPublicationLogId: string | undefined;
  let authorityPublicationTimeoutMs = DEFAULT_LOOKUP_TIMEOUT_MS;
  let authorityPublicationMaxBytes = DEFAULT_LOOKUP_MAX_BYTES;
  let requireAppendOnlyRevocation = false;
  let requireAuthorizedExecution = false;
  let statusEvidence: string | undefined;
  let statusEvidenceKey: string | undefined;
  let statusSource: string | undefined;
  let requireStatusEvidence = false;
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
      case "--keyring":
        keyring = next();
        break;
      case "--authorizer-key":
        authorizerKey = next();
        break;
      case "--policy-file":
        policyFile = next();
        break;
      case "--admission":
        admission = next();
        break;
      case "--authority-state":
        // Repeatable: a receiver may hold several statements about one grant,
        // and the verifier says which one it read.
        authorityStates.push(next());
        break;
      case "--authority-state-url":
        authorityStateUrls.push(next());
        break;
      case "--revocation-application":
        // Repeatable: two records that disagree are a conflict, and a receiver
        // that is shown only one of them cannot report the conflict.
        revocationApplications.push(next());
        break;
      case "--revocation-application-key":
        revocationApplicationKey = next();
        break;
      case "--revocation-verifier-id":
        revocationVerifierId = next();
        break;
      case "--revocation-commit":
        revocationCommit = next();
        break;
      case "--decision-commit":
        decisionCommit = next();
        break;
      case "--verifier-membership":
        verifierMembership = next();
        break;
      case "--verifier-checkpoint":
        verifierCheckpointPath = next();
        break;
      case "--require-verifier-ordering":
        requireVerifierOrdering = true;
        break;
      case "--authority-state-timeout":
        authorityStateTimeoutMs = Number(next()) * 1000;
        if (!Number.isFinite(authorityStateTimeoutMs) || authorityStateTimeoutMs <= 0) {
          usage("--authority-state-timeout needs a positive number of seconds");
        }
        break;
      case "--authority-state-max-bytes":
        authorityStateMaxBytes = Number(next());
        if (!Number.isInteger(authorityStateMaxBytes) || authorityStateMaxBytes <= 0) {
          usage("--authority-state-max-bytes needs a positive integer");
        }
        break;
      case "--require-append-only-revocation":
        requireAppendOnlyRevocation = true;
        break;
      case "--authority-publication":
        authorityPublication = next();
        break;
      case "--authority-publication-url":
        authorityPublicationUrl = next();
        break;
      case "--authority-publication-key":
        authorityPublicationKey = next();
        break;
      case "--authority-publication-log-id":
        authorityPublicationLogId = next();
        break;
      case "--authority-publication-timeout":
        authorityPublicationTimeoutMs = Number(next()) * 1000;
        if (!Number.isFinite(authorityPublicationTimeoutMs) || authorityPublicationTimeoutMs <= 0) {
          usage("--authority-publication-timeout needs a positive number of seconds");
        }
        break;
      case "--authority-publication-max-bytes":
        authorityPublicationMaxBytes = Number(next());
        if (!Number.isInteger(authorityPublicationMaxBytes) || authorityPublicationMaxBytes <= 0) {
          usage("--authority-publication-max-bytes needs a positive integer");
        }
        break;
      case "--policy":
        policy = next();
        break;
      case "--evaluate-at":
        evaluateAt = next();
        break;
      case "--signer-key-id":
        signerKeyId = next();
        break;
      case "--expected-payload-hash":
        expectedPayloadHash = next();
        break;
      case "--max-delegation-depth":
        maxDepth = Number(next());
        if (!Number.isInteger(maxDepth)) usage("--max-delegation-depth needs an integer");
        break;
      case "--require-authorized-execution":
        requireAuthorizedExecution = true;
        break;
      case "--status-evidence":
        statusEvidence = next();
        break;
      case "--status-evidence-key":
        statusEvidenceKey = next();
        break;
      case "--status-source":
        statusSource = next();
        break;
      case "--require-status-evidence":
        requireStatusEvidence = true;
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
  if (keyring) options.keyring = parseStrict(readJsonFile(keyring));
  if (authorizerKey) {
    // One key, given directly, is a keyring with one entry. The id is derived
    // rather than taken from the caller, so the label always describes the key.
    const material = readKey(authorizerKey);
    const id = "sha256:" + sha256Hex(material);
    options.keyring = {
      schema: "nti.keyring/1",
      keys: [{ key_id: id, public_key: Buffer.from(material).toString("hex") }],
    };
  }
  if (policyFile) options.policyDocument = parseStrict(readJsonFile(policyFile)) as never;
  if (admission) options.admission = parseStrict(readJsonFile(admission)) as never;
  const authorityStateText = authorityStates.map((path) => readJsonFile(path));
  const authorityStateSources: string[] = [...authorityStates];
  for (const url of authorityStateUrls) {
    try {
      authorityStateText.push(
        await fetchAuthorityStateText(url, {
          timeoutMs: authorityStateTimeoutMs,
          maxBytes: authorityStateMaxBytes,
        }),
      );
      authorityStateSources.push(url);
    } catch (error) {
      if (error instanceof InvalidAuthorityStateUrl) {
        usage(`${url}: ${error.message}`);
      }
      if (error instanceof AuthorityStateLookupError) {
        process.stderr.write(`nti-verify: authority state URL ${url} was not read: ${error.message}\n`);
        continue;
      }
      throw error;
    }
  }
  const authorityStateDocuments = authorityStateText.map((text) => parseStrict(text));
  if (authorityStateDocuments.length === 1) options.snapshotDocument = authorityStateDocuments[0];
  if (authorityStateDocuments.length > 1) options.snapshotDocuments = authorityStateDocuments;
  options.snapshotSources = authorityStateSources;
  if (revocationApplications.length > 0) {
    options.revocationApplications = revocationApplications.map((path) => parseStrict(readJsonFile(path)));
  }
  if (revocationApplicationKey) options.revocationApplicationKey = readKey(revocationApplicationKey);
  if (revocationVerifierId) options.revocationVerifierId = revocationVerifierId;
  if (revocationCommit) options.revocationCommit = parseStrict(readJsonFile(revocationCommit));
  if (decisionCommit) options.decisionCommit = parseStrict(readJsonFile(decisionCommit));
  if (verifierMembership) options.verifierMembership = parseStrict(readJsonFile(verifierMembership));
  if (verifierCheckpointPath) options.verifierCheckpoint = parseStrict(readJsonFile(verifierCheckpointPath));
  if (requireVerifierOrdering) options.requireVerifierOrdering = true;
  if (authorityPublication) {
    options.authorityPublication = parseStrict(readJsonFile(authorityPublication));
  }
  if (authorityPublicationUrl) {
    try {
      options.authorityPublication = parseStrict(
        await fetchAuthorityStateText(authorityPublicationUrl, {
          timeoutMs: authorityPublicationTimeoutMs,
          maxBytes: authorityPublicationMaxBytes,
        }),
      );
    } catch (error) {
      if (error instanceof InvalidAuthorityStateUrl) usage(`${authorityPublicationUrl}: ${error.message}`);
      if (error instanceof AuthorityStateLookupError) {
        options.authorityPublicationError = `publication URL was not read: ${error.message}`;
        process.stderr.write(
          `nti-verify: authority publication URL ${authorityPublicationUrl} was not read: ${error.message}\n`,
        );
      } else {
        throw error;
      }
    }
  }
  if (authorityPublicationKey) options.authorityPublicationKey = readKey(authorityPublicationKey);
  if (authorityPublicationLogId) options.authorityPublicationLogId = authorityPublicationLogId;
  if (requireAppendOnlyRevocation) options.requireAppendOnlyRevocation = true;
  if (policy) options.policy = policy;
  if (evaluateAt) {
    // A mistyped instant is a usage error, not an absent one: reading it as
    // absent turns a typo into an INCONCLUSIVE that looks like an evidence gap.
    if (parseInstant(evaluateAt) === null) {
      usage(`--evaluate-at ${JSON.stringify(evaluateAt)} is not an RFC 3339 instant with an offset`);
      process.exit(EXIT_USAGE);
    }
    options.evaluateAt = evaluateAt;
  }
  if (signerKeyId) options.signerKeyId = signerKeyId;
  if (expectedPayloadHash) options.expectedPayloadHash = expectedPayloadHash;
  if (maxDepth !== undefined) options.maxDepth = maxDepth;
  if (requireAuthorizedExecution) options.requireAuthorizedExecution = true;
  if (statusEvidence) options.statusResponse = parseStrict(readJsonFile(statusEvidence));
  if (statusEvidenceKey) options.statusKey = readKey(statusEvidenceKey);
  if (statusSource) options.statusSource = statusSource;
  if (requireStatusEvidence) options.requireStatusResponse = true;
  if (statusEvidence && trustStore) {
    // A source this receiver accepts may name the versions it will read; the
    // response is refused against that list when it declares another.
    const store = options.trustStore as Record<string, unknown>;
    const sources = Array.isArray(store.status_sources) ? store.status_sources : [];
    const document = options.statusResponse as Record<string, unknown>;
    const match = sources.find(
      (entry) => entry !== null && typeof entry === "object" && (entry as Record<string, unknown>).source_id === document?.source_id,
    ) as Record<string, unknown> | undefined;
    if (match && Array.isArray(match.source_versions) && match.source_versions.length > 0) {
      options.acceptedStatusVersions = match.source_versions.filter((v): v is string => typeof v === "string");
    }
  }

  try {
    const report = verify(readJsonFile(positional[0]!), readKey(key), options);
    if (json) {
      process.stdout.write(JSON.stringify(report, null, 2) + "\n");
    } else {
      const lines = [`verdict: ${report.verdict}`];
      if (report.verdict !== "PASS" && report.reasons.length > 0) {
        lines.push(`  reason: ${report.reasons.join(", ")}`);
      }
      lines.push(`  integrity: ${report.integrity}`, `  authority: ${report.authority}`);
      if (report.anchor !== null) lines.push(`  anchor: ${report.anchor}`);
      if (report.clearing !== null) lines.push(`  clearing: ${report.clearing}`);
      for (const failure of report.failures) lines.push(`  failure: ${failure}`);
      for (const unknown of report.undecidable) lines.push(`  undecidable: ${unknown}`);
      for (const note of report.notes) lines.push(`  note: ${note}`);
      if (report.claims) {
        lines.push(`  authorized execution: ${report.claims.authorized_execution}`);
        for (const [name, claim] of Object.entries(report.claims.dimensions)) {
          if (claim.state !== "established") lines.push(`    ${claim.state.padEnd(15)} ${name}: ${claim.basis}`);
        }
        if (report.claims.authorized_execution !== "established") {
          lines.push(
            "  NOT-AN-AUTHORIZATION-CLAIM: the verdict above answers whether these bytes are " +
              "intact and attributable. It does not answer whether the effect was authorised; " +
              "the dimensions listed are what stands between this receipt and that claim.",
          );
        }
      }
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

process.exitCode = await main(process.argv.slice(2));
