/**
 * A status answer the registry signed, checked as a document.
 *
 * The `receiver_observation` / `observed_status` block inside a receipt is the
 * issuer's own account of what a status source said. Its fields are committed by
 * the receipt root, so they cannot be edited after signing, but the account is
 * still written by the party whose decision is under examination.
 *
 * `nti.status-response/1` is that answer as its own signed document: what the
 * registry read, when it read it, which version answered, and which subject the
 * answer is about. The four timestamps are different questions and stay apart:
 * `requested_at` is when the asker asked and is never evidence of freshness,
 * `observed_at` is when the registry formed the answer (the freshness clock),
 * `effective_at` is when the reported status took effect (often earlier, and the
 * one compared against a decision), and `status.revoked_at` is the effective
 * time of a withdrawal when there is one.
 *
 * Nothing here decides a verdict. It returns failures and unknown findings for
 * the caller to place in the authority layer.
 */

import { canonicalBytes } from "./canonical.ts";
import { JsonNumber } from "./json-strict.ts";
import { sha256Hex } from "./merkle.ts";

export const STATUS_RESPONSE_SCHEMA = "nti.status-response/1";

const REQUIRED = ["schema", "source_id", "source_version", "observed_at", "subject", "status", "signature"];
const EXECUTED = ["executed", "active", "ok", "success", "allowed"];

const obj = (value: unknown): Record<string, unknown> =>
  value !== null && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {};
const text = (value: unknown): string | undefined => (typeof value === "string" ? value : undefined);
const number = (value: unknown): number | undefined => {
  if (value instanceof JsonNumber) return value.value;
  if (typeof value === "number" && Number.isFinite(value)) return value;
  return undefined;
};

export function parseStatusInstant(value: unknown): Date | null {
  if (typeof value !== "string") return null;
  if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$/.test(value)) return null;
  const milliseconds = Date.parse(value);
  return Number.isNaN(milliseconds) ? null : new Date(milliseconds);
}

export function statusDigest(document: Record<string, unknown>): string {
  const body: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(document)) if (key !== "signature") body[key] = value;
  return sha256Hex(canonicalBytes(body as never));
}

export interface StatusResponseView {
  document: Record<string, unknown> | null;
  verified: boolean;
  why: string;
  failures: string[];
  undecidable: string[];
  // Findings that say "this answer does not describe the instant asked about"
  // rather than "this answer is missing a field". The caller turns them into the
  // STALE reason.
  stale: string[];
  signer_key_id: string | null;
}

export function loadStatusResponse(
  document: unknown,
  verifier: (alg: string, key: Uint8Array, sigHex: string, body: Uint8Array) => boolean,
  publicKey: Uint8Array | null,
  keys: Record<string, Uint8Array> | null = null,
): StatusResponseView {
  const response: StatusResponseView = {
    document: document !== null && typeof document === "object" && !Array.isArray(document) ? obj(document) : null,
    verified: false,
    why: "",
    failures: [],
    undecidable: [],
    stale: [],
    signer_key_id: null,
  };
  if (response.document === null) {
    response.undecidable.push("the status response is not a JSON object");
    return response;
  }
  const missing = REQUIRED.filter((key) => !(key in response.document!));
  if (missing.length > 0) {
    response.undecidable.push(
      `the status response is missing ${missing.join(", ")}: it is not a ${STATUS_RESPONSE_SCHEMA} document`,
    );
    return response;
  }
  if (response.document.schema !== STATUS_RESPONSE_SCHEMA) {
    response.undecidable.push(
      `the status response declares schema ${JSON.stringify(response.document.schema ?? null)}, expected ${STATUS_RESPONSE_SCHEMA}`,
    );
    return response;
  }
  if (Object.keys(obj(response.document.subject)).length === 0 || Object.keys(obj(response.document.status)).length === 0) {
    response.undecidable.push("the status response's subject or status is not an object");
    return response;
  }
  const signature = obj(response.document.signature);
  if (Object.keys(signature).length === 0) {
    response.undecidable.push("the status response carries no signature object");
    return response;
  }
  response.signer_key_id = text(signature.key_id) ?? null;
  let key = publicKey;
  if (key === null && keys !== null && response.signer_key_id !== null) {
    key = keys[response.signer_key_id] ?? null;
  }
  if (key === null) {
    response.undecidable.push(
      "no key was supplied for the status response's signer, so the response is unverified",
    );
    return response;
  }
  const body: Record<string, unknown> = {};
  for (const [name, value] of Object.entries(response.document)) if (name !== "signature") body[name] = value;
  if (!verifier(text(signature.alg) ?? "", key, text(signature.value) ?? "", canonicalBytes(body as never))) {
    response.failures.push(
      "the status response's signature does not verify under the supplied key: the bytes are not a " +
        "statement by the source they name",
    );
    return response;
  }
  response.verified = true;
  response.why = "signature verifies under the supplied key";
  return response;
}

export function checkAgainstReceipt(
  response: StatusResponseView,
  receipt: Record<string, unknown>,
  options: {
    maxAge?: number;
    expectedSource?: string | null;
    acceptedVersions?: string[] | null;
  } = {},
): { failures: string[]; undecidable: string[]; stale: string[] } {
  const failures = [...response.failures];
  const undecidable = [...response.undecidable];
  const stale: string[] = [];
  const markStale = (finding: string) => {
    undecidable.push(finding);
    stale.push(finding);
  };
  if (!response.verified || response.document === null) return { failures, undecidable, stale };
  const document = response.document;
  const observationRaw = receipt.receiver_observation ?? receipt.observed_status;
  const observation = obj(observationRaw);
  const maxAge = options.maxAge ?? 0;

  const sourceId = text(document.source_id);
  if (options.expectedSource !== undefined && options.expectedSource !== null && sourceId !== options.expectedSource) {
    failures.push(
      `the status response was signed by ${JSON.stringify(sourceId ?? null)}, and this receiver accepts ` +
        `only ${JSON.stringify(options.expectedSource)} as a status source`,
    );
  }
  const receiptSource = text(observation.source_id);
  if (receiptSource !== undefined && receiptSource !== sourceId) {
    failures.push(
      `the receipt names ${JSON.stringify(receiptSource)} as its status source and the signed response is ` +
        `from ${JSON.stringify(sourceId ?? null)}: the receipt is answered by a witness it does not name`,
    );
  }
  if (options.acceptedVersions !== undefined && options.acceptedVersions !== null) {
    const version = text(document.source_version);
    if (version === undefined || !options.acceptedVersions.includes(version)) {
      failures.push(
        `the signed response claims source_version ${JSON.stringify(version ?? null)}, which this receiver ` +
          `does not accept (${[...options.acceptedVersions].sort().join(", ")})`,
      );
    }
  }
  const receiptVersion = text(observation.source_version);
  if (receiptVersion !== undefined && receiptVersion !== document.source_version) {
    failures.push(
      `the receipt records source_version ${JSON.stringify(receiptVersion)} and the signed response says ` +
        `${JSON.stringify(document.source_version ?? null)}: one of the two is wrong`,
    );
  }

  const bound = text(observation.response_digest);
  const computed = statusDigest(document);
  if (bound === undefined || bound === "") {
    undecidable.push(
      "the receipt binds no response_digest, so the signed response cannot be tied to the answer the " +
        "receipt says it used",
    );
  } else if (bound !== computed) {
    failures.push(
      `the receipt binds response_digest ${bound} and the signed response hashes to ${computed}: the ` +
        "response produced here is not the answer relied on",
    );
  }

  const subject = obj(document.subject);
  const action = obj(receipt.action);
  const pairs: [string, unknown, unknown][] = [
    ["receipt_id", subject.receipt_id, receipt.receipt_id],
    ["capability_id", subject.capability_id, action.capability_id],
    ["capability_token_ref", subject.capability_token_ref, action.capability_token_ref],
  ];
  for (const [name, declared, actual] of pairs) {
    if (declared !== undefined && declared !== null && actual !== undefined && actual !== null && declared !== actual) {
      failures.push(
        `the signed response is about ${name} ${JSON.stringify(declared)}, and the receipt carries ` +
          `${JSON.stringify(actual)}: the answer belongs to a different action`,
      );
    }
  }

  const observed = parseStatusInstant(document.observed_at);
  if (observed === null) {
    undecidable.push(
      "the signed response's observed_at is not an RFC 3339 instant, so its freshness is a gap rather " +
        "than an answer",
    );
  } else {
    const issued = parseStatusInstant(receipt.issued_at);
    if (issued === null) {
      undecidable.push(
        "the receipt's issued_at is not an RFC 3339 instant, so the response cannot be placed against " +
          "the decision",
      );
    } else {
      const age = (issued.getTime() - observed.getTime()) / 1000;
      if (age < 0) {
        markStale(
          `the signed response was observed ${Math.trunc(Math.abs(age))}s after the receipt was issued: ` +
            "the ordering is impossible, so one clock or one record is wrong",
        );
      } else if (maxAge > 0 && age > maxAge) {
        markStale(
          `the signed response was observed ${Math.trunc(age)}s before issue, beyond the ${maxAge}s ` +
            "freshness window: the answer may have changed since it was read",
        );
      }
    }
  }
  const requested = parseStatusInstant(document.requested_at);
  if (requested !== null && observed !== null && requested.getTime() > observed.getTime()) {
    undecidable.push("the signed response was requested after it was observed, which cannot both be true");
  }

  const status = obj(document.status);
  const effective = parseStatusInstant(document.effective_at);
  const revoked = parseStatusInstant(status.revoked_at);
  if (revoked !== null && effective !== null && revoked.getTime() !== effective.getTime()) {
    failures.push(
      `the signed response carries two effective times, revoked_at ${revoked.toISOString()} and ` +
        `effective_at ${effective.toISOString()}, that disagree`,
    );
  }
  const receiptRevoked = parseStatusInstant(observation.revoked_at);
  if (revoked !== null && receiptRevoked !== null && revoked.getTime() !== receiptRevoked.getTime()) {
    failures.push(
      `the signed response records the revocation at ${revoked.toISOString()} and the receipt records ` +
        `${receiptRevoked.toISOString()}: the witness and the account disagree about when the authority went`,
    );
  }
  const reason = text(status.reason_code);
  const receiptReason = text(observation.reason_code);
  if (reason !== undefined && receiptReason !== undefined && reason !== receiptReason) {
    failures.push(
      `the signed response says reason_code ${JSON.stringify(reason)} and the receipt records ` +
        `${JSON.stringify(receiptReason)}: the two answers are not the same answer`,
    );
  }
  if (reason !== undefined && EXECUTED.includes(reason) && revoked !== null) {
    const issued = parseStatusInstant(receipt.issued_at);
    if (issued !== null && revoked.getTime() <= issued.getTime()) {
      failures.push(
        `the signed response reports reason_code ${JSON.stringify(reason)} and a revocation effective at ` +
          `${revoked.toISOString()}, at or before the receipt's issued_at ${issued.toISOString()}: an ` +
          "executed status after the withdrawal cannot both be true",
      );
    }
  }
  return { failures, undecidable, stale };
}

export { number as statusNumber };
