/**
 * When a verifier applied a revocation, as its own signed record says.
 *
 * The authority's `revoked_at` is a claim about the grant. It is not a
 * statement about what any verifier had done when it answered, and comparing it
 * with a decision's `issued_at` orders two other parties' clocks. This module
 * carries the missing fact -- `applied_at`, signed by the verifier -- and the
 * one rule that compares it with an instant.
 *
 * A record that is unsigned, edited after signing, signed by a key the receiver
 * does not hold, applied by another verifier, or bound to another revocation
 * leaves the order unknown. Unknown is reported as unknown: it is never turned
 * into a pass, and it is never turned into a failure on someone else's clock.
 *
 * This file is the TypeScript counterpart of
 * `nti_conformance/revocation_applied.py`; the two are compared by the parity
 * suite, so the wording of each answer is kept identical.
 */

import { createHash } from "node:crypto";

import { canonicalBytes } from "./canonical.ts";
import { JsonNumber, type JsonValue } from "./json-strict.ts";

export const SCHEMA = "nti.revocation.application/1";
export const ALG = "ML-DSA-87";

export const APPLIED_BEFORE = "applied_before_instant";
export const APPLIED_AFTER = "applied_after_instant";
export const ORDER_INDETERMINATE = "order_indeterminate";
export const ORDER_CONFLICTING = "order_conflicting";
export const ORDER_ABSENT = "no_application_record";

export const CLOCK_SOURCES = ["verifier-clock", "hsm-counter", "timestamp-authority"] as const;

export const REASON_MISSING = "revocation_application_missing";
export const REASON_UNRELIABLE = "revocation_application_unreliable";
export const REASON_CONFLICTING = "revocation_application_conflicting";
export const REASON_INDETERMINATE = "revocation_application_order_indeterminate";

const ESTABLISHED = "established";
const CONTRADICTED = "contradicted";
const NOT_ESTABLISHED = "not_established";

/** The three answers this module can give; a subset of the report's vocabulary. */
export type OrderingState = typeof ESTABLISHED | typeof CONTRADICTED | typeof NOT_ESTABLISHED;

const TOP_MEMBERS = ["schema", "verifier", "applied_at", "revocation", "provenance", "signature"];
const VERIFIER_MEMBERS = ["id"];
const REVOCATION_MEMBERS = [
  "status_source",
  "status_record_digest",
  "authorization_id",
  "revoked_at",
  "reason_code",
];
const PROVENANCE_MEMBERS = ["clock_source", "uncertainty_seconds", "proof_digest"];
const SIGNATURE_MEMBERS = ["alg", "key_id", "value"];

/** The reader keeps numbers as `JsonNumber`, so a count has to be unwrapped. */
const asInteger = (value: unknown): number | undefined => {
  if (value instanceof JsonNumber) return value.isInteger ? value.value : undefined;
  if (typeof value === "number" && Number.isInteger(value)) return value;
  return undefined;
};

const obj = (value: unknown): Record<string, unknown> =>
  value !== null && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {};
const text = (value: unknown): string | undefined => (typeof value === "string" ? value : undefined);
const meaningful = (value: unknown): boolean => typeof value === "string" && value.trim() !== "";

export function parseInstant(value: unknown): Date | null {
  if (typeof value !== "string") return null;
  const parsed = new Date(value);
  if (Number.isNaN(parsed.getTime())) return null;
  // An instant without an offset is not an instant: it names a wall clock.
  if (!/(Z|[+-]\d{2}:?\d{2})$/.test(value)) return null;
  return parsed;
}

export function fmt(moment: Date | null): string {
  if (moment === null) return "null";
  return moment.toISOString().replace(".000Z", "Z");
}

export function statementDigest(document: Record<string, unknown>): string {
  return (
    "sha256:" + createHash("sha256").update(canonicalBytes(document as JsonValue)).digest("hex")
  );
}

export interface ApplicationRecord {
  document: Record<string, unknown>;
  verifierId: string | null;
  appliedAt: Date | null;
  uncertaintySeconds: number;
  clockSource: string | null;
  proofDigest: string | null;
  verified: boolean;
  why: string;
  problems: string[];
}

export interface OrderedApplication {
  supplied: boolean;
  verified: boolean;
  verifierId: string | null;
  appliedAt: Date | null;
  uncertaintySeconds: number;
  clockSource: string | null;
  proofDigest: string | null;
  why: string;
  problems: string[];
  /** Every distinct application time an authentic record names. */
  times: Date[];
}

export interface LoadOptions {
  keys?: Record<string, Uint8Array> | null;
  publicKey?: Uint8Array | null;
  expectedVerifierId?: string | null;
  statusRecord?: Record<string, unknown> | null;
  revocation?: Record<string, unknown> | null;
  requireReference?: boolean;
}

export function keyId(publicKey: Uint8Array): string {
  return "sha256:" + createHash("sha256").update(publicKey).digest("hex");
}

export function body(document: Record<string, unknown>): Uint8Array {
  const { signature: _signature, ...rest } = document;
  return canonicalBytes(rest as JsonValue);
}

function structureProblems(document: unknown): string[] {
  if (document === null || typeof document !== "object" || Array.isArray(document)) {
    return ["the record is not an object"];
  }
  const record = document as Record<string, unknown>;
  const problems: string[] = [];
  const unknown = Object.keys(record).filter((name) => !TOP_MEMBERS.includes(name));
  if (unknown.length > 0) problems.push(`unknown members ${JSON.stringify(unknown.sort())}`);
  if (record.schema !== SCHEMA) {
    problems.push(`schema is ${JSON.stringify(record.schema ?? null)}, expected ${JSON.stringify(SCHEMA)}`);
  }
  const verifier = obj(record.verifier);
  if (Object.keys(verifier).length === 0) {
    problems.push("verifier is absent or not an object");
  } else {
    const extra = Object.keys(verifier).filter((name) => !VERIFIER_MEMBERS.includes(name));
    if (extra.length > 0) problems.push(`verifier carries unknown members ${JSON.stringify(extra.sort())}`);
    if (!meaningful(verifier.id)) problems.push("verifier.id is absent");
  }
  if (parseInstant(record.applied_at) === null) {
    problems.push("applied_at is absent, or is not an RFC 3339 instant with an offset");
  }
  const revocation = obj(record.revocation);
  if (Object.keys(revocation).length === 0) {
    problems.push("revocation is absent or not an object");
  } else {
    const missing = ["status_source", "status_record_digest", "revoked_at", "authorization_id"].filter(
      (name) => !(name in revocation),
    );
    if (missing.length > 0) problems.push(`revocation omits ${JSON.stringify(missing.sort())}`);
    const extra = Object.keys(revocation).filter((name) => !REVOCATION_MEMBERS.includes(name));
    if (extra.length > 0) problems.push(`revocation carries unknown members ${JSON.stringify(extra.sort())}`);
    if (revocation.revoked_at !== null && parseInstant(revocation.revoked_at) === null) {
      problems.push("revocation.revoked_at is not an RFC 3339 instant with an offset");
    }
  }
  const provenance = obj(record.provenance);
  if (Object.keys(provenance).length === 0) {
    problems.push("provenance is absent or not an object");
  } else {
    const missing = ["clock_source", "uncertainty_seconds"].filter((name) => !(name in provenance));
    if (missing.length > 0) problems.push(`provenance omits ${JSON.stringify(missing.sort())}`);
    const extra = Object.keys(provenance).filter((name) => !PROVENANCE_MEMBERS.includes(name));
    if (extra.length > 0) problems.push(`provenance carries unknown members ${JSON.stringify(extra.sort())}`);
    const clock = provenance.clock_source;
    if (typeof clock !== "string" || !(CLOCK_SOURCES as readonly string[]).includes(clock)) {
      problems.push(
        `provenance.clock_source ${JSON.stringify(clock ?? null)} is not one of ${JSON.stringify([...CLOCK_SOURCES])}`,
      );
    }
    const seconds = asInteger(provenance.uncertainty_seconds);
    if (seconds === undefined || seconds < 0) {
      problems.push("provenance.uncertainty_seconds must be a non-negative integer");
    }
    if (clock === "timestamp-authority" && !meaningful(provenance.proof_digest)) {
      problems.push(
        "provenance.clock_source is timestamp-authority and no proof_digest names the token the timestamp rests on",
      );
    }
  }
  const signature = record.signature;
  if (signature === null || typeof signature !== "object" || Array.isArray(signature)) {
    problems.push("signature is absent: an unsigned timestamp is not evidence");
  } else {
    const signed = signature as Record<string, unknown>;
    const extra = Object.keys(signed).filter((name) => !SIGNATURE_MEMBERS.includes(name));
    if (extra.length > 0) problems.push(`signature carries unknown members ${JSON.stringify(extra.sort())}`);
    if (signed.alg !== ALG) {
      problems.push(`signature.alg is ${JSON.stringify(signed.alg ?? null)}, expected ${JSON.stringify(ALG)}`);
    }
    if (!meaningful(signed.value)) problems.push("signature.value is absent");
  }
  return problems;
}

function referenceProblems(
  document: Record<string, unknown>,
  statusRecord: Record<string, unknown> | null,
  revocation: Record<string, unknown> | null,
): string[] {
  if (statusRecord === null) return [];
  const named = obj(document.revocation);
  const problems: string[] = [];
  const expected = statementDigest(statusRecord);
  if (named.status_record_digest !== expected) {
    problems.push(
      `revocation.status_record_digest is ${JSON.stringify(named.status_record_digest ?? null)}, but the status statement in hand hashes to ${JSON.stringify(expected)}`,
    );
  }
  const claimed = named.revoked_at ?? null;
  const authoritative = statusRecord.revoked_at ?? null;
  if (claimed !== authoritative) {
    problems.push(
      `revocation.revoked_at is ${JSON.stringify(claimed)}, and the status statement records ${JSON.stringify(authoritative)}: the record describes a different withdrawal than the one in hand`,
    );
  }
  const namedAuthorization = named.authorization_id ?? null;
  const authoritativeId = statusRecord.authorization_id ?? null;
  if (namedAuthorization !== authoritativeId) {
    problems.push(
      `revocation.authorization_id is ${JSON.stringify(namedAuthorization)} and the status statement names ${JSON.stringify(authoritativeId)}`,
    );
  }
  if (revocation !== null && meaningful(revocation.status_source) && named.status_source !== revocation.status_source) {
    problems.push(
      `revocation.status_source is ${JSON.stringify(named.status_source ?? null)}, and the answer in hand came from ${JSON.stringify(revocation.status_source)}`,
    );
  }
  return problems;
}

/** Check records against the status statement they name. Never throws on a bad record. */
export function loadApplication(
  documents: unknown,
  verify: (alg: string, key: Uint8Array, sigHex: string, message: Uint8Array) => boolean,
  options: LoadOptions = {},
): OrderedApplication {
  const list = Array.isArray(documents) ? documents : documents === undefined || documents === null ? [] : [documents];
  const application: OrderedApplication = {
    supplied: list.length > 0,
    verified: false,
    verifierId: null,
    appliedAt: null,
    uncertaintySeconds: 0,
    clockSource: null,
    proofDigest: null,
    why: "",
    problems: [],
    times: [],
  };
  const statusRecord = options.statusRecord ?? null;
  if (options.requireReference === true && list.length > 0 && statusRecord === null) {
    application.problems.push(
      "the record cannot be bound to a status statement: none was supplied with the receipt, so which revocation it applied is not established",
    );
    application.why = application.problems.join("; ");
    return application;
  }
  let publicKey = options.publicKey ?? null;
  const authentic: Record<string, unknown>[] = [];
  for (const candidate of list) {
    const problems = structureProblems(candidate);
    if (problems.length > 0) {
      application.problems.push(...problems);
      continue;
    }
    const document = candidate as Record<string, unknown>;
    const signature = obj(document.signature);
    if (publicKey === null && options.keys) {
      publicKey = options.keys[String(signature.key_id)] ?? null;
    }
    if (publicKey === null) {
      application.problems.push(
        `no key was supplied for the signer ${JSON.stringify(signature.key_id ?? null)}, so the record's time is not authenticated`,
      );
      continue;
    }
    if (signature.key_id !== keyId(publicKey)) {
      application.problems.push(
        `signature.key_id is ${JSON.stringify(signature.key_id ?? null)} and the supplied key is ${JSON.stringify(keyId(publicKey))}: the record names a key that is not the one presented`,
      );
      continue;
    }
    const signatureHex = String(signature.value ?? "");
    if (!/^[0-9a-fA-F]*$/.test(signatureHex) || signatureHex.length === 0) {
      application.problems.push("signature.value is not hex");
      continue;
    }
    if (!verify(String(signature.alg), publicKey, signatureHex, body(document))) {
      application.problems.push("signature does not verify over the record body");
      continue;
    }
    const verifierId = String(obj(document.verifier).id);
    if (options.expectedVerifierId !== undefined && options.expectedVerifierId !== null && verifierId !== options.expectedVerifierId) {
      application.problems.push(
        `the record was applied by ${JSON.stringify(verifierId)} and this receiver is ${JSON.stringify(options.expectedVerifierId)}: another verifier's application is not this one's`,
      );
      continue;
    }
    const references = referenceProblems(document, statusRecord, options.revocation ?? null);
    if (references.length > 0) {
      application.problems.push(...references);
      continue;
    }
    authentic.push(document);
  }
  if (authentic.length === 0) {
    application.why = application.problems.length > 0 ? application.problems.join("; ") : "no record was supplied";
    return application;
  }
  const times: Date[] = [];
  for (const document of authentic) {
    const moment = parseInstant(document.applied_at) as Date;
    if (!times.some((seen) => seen.getTime() === moment.getTime())) times.push(moment);
  }
  const first = authentic[0] as Record<string, unknown>;
  application.verified = true;
  application.verifierId = String(obj(first.verifier).id);
  application.clockSource = String(obj(first.provenance).clock_source);
  application.proofDigest = (obj(first.provenance).proof_digest as string | undefined) ?? null;
  application.uncertaintySeconds = Math.max(
    ...authentic.map((document) => asInteger(obj(document.provenance).uncertainty_seconds) ?? 0),
  );
  application.times = times;
  application.appliedAt = times[0] as Date;
  application.why =
    times.length > 1
      ? "two authentic records disagree about when the revocation was applied"
      : `signature verifies under ${keyId(publicKey as Uint8Array)}` +
        (authentic.length > 1 ? `; ${authentic.length} identical copies, applied once` : "");
  return application;
}

export function orderAt(
  application: OrderedApplication | null,
  instant: Date | null,
): { order: string; basis: string } {
  if (application === null || !application.supplied) {
    return {
      order: ORDER_ABSENT,
      basis: "no revocation-application record was supplied, so when this verifier applied the revocation is not established",
    };
  }
  if (!application.verified) {
    return {
      order: ORDER_INDETERMINATE,
      basis:
        "the revocation-application record cannot be relied on: " +
        (application.why === "" ? "it did not verify" : application.why),
    };
  }
  if (application.times.length > 1) {
    return {
      order: ORDER_CONFLICTING,
      basis:
        "two records signed by this verifier name different application times (" +
        application.times.map((moment) => fmt(moment)).sort().join(", ") +
        "), so which one applied is not established",
    };
  }
  if (instant === null) {
    return { order: ORDER_INDETERMINATE, basis: "there is no evaluation instant to order the application against" };
  }
  const applied = application.appliedAt as Date;
  const window = application.uncertaintySeconds * 1000;
  if (applied.getTime() + window <= instant.getTime()) {
    return {
      order: APPLIED_BEFORE,
      basis: `this verifier recorded the revocation as applied at ${fmt(applied)} (uncertainty ±${application.uncertaintySeconds}s), at or before the instant ${fmt(instant)}`,
    };
  }
  if (applied.getTime() - window > instant.getTime()) {
    return {
      order: APPLIED_AFTER,
      basis: `this verifier recorded the revocation as applied at ${fmt(applied)} (uncertainty ±${application.uncertaintySeconds}s), after the instant ${fmt(instant)}`,
    };
  }
  return {
    order: ORDER_INDETERMINATE,
    basis: `the record's application time ${fmt(applied)} with uncertainty ±${application.uncertaintySeconds}s spans the instant ${fmt(instant)}, so the order of the two is not established`,
  };
}

export interface Conclusion {
  state: OrderingState;
  basis: string;
  evidence: string[];
  reason: string | null;
  order: string;
}

/**
 * The dimension state for "was the grant live at `instant`".
 *
 * The authority's claim is quoted and never used to order events by itself: the
 * order comes from the verifier's own authenticated record.
 */
export function conclude(
  revokedAt: Date | null,
  instant: Date | null,
  application: OrderedApplication | null,
  basisSource: string,
): Conclusion {
  if (revokedAt === null) {
    return {
      state: ESTABLISHED,
      basis: `no revocation is recorded in ${basisSource}`,
      evidence: instant === null ? [] : [`instant=${fmt(instant)}`],
      reason: null,
      order: ORDER_ABSENT,
    };
  }
  if (instant !== null && revokedAt.getTime() > instant.getTime()) {
    return {
      state: ESTABLISHED,
      basis: `the withdrawal recorded in ${basisSource} at ${fmt(revokedAt)} follows the instant ${fmt(instant)}: the grant was live when it was read`,
      evidence: [`revoked_at=${fmt(revokedAt)}`, `instant=${fmt(instant)}`],
      reason: null,
      order: application === null ? ORDER_ABSENT : orderAt(application, instant).order,
    };
  }
  const ordered =
    application === null
      ? {
          order: ORDER_ABSENT,
          basis:
            "no revocation-application record was supplied, so when this verifier applied the revocation is not established",
        }
      : orderAt(application, instant);
  const evidence = [`revoked_at=${fmt(revokedAt)}`, `instant=${fmt(instant)}`, `revocation_application=${ordered.order}`];
  if (ordered.order === APPLIED_BEFORE) {
    return {
      state: CONTRADICTED,
      basis: `${ordered.basis}; the authority records the withdrawal at ${fmt(revokedAt)} in ${basisSource}`,
      evidence,
      reason: null,
      order: ordered.order,
    };
  }
  if (ordered.order === APPLIED_AFTER) {
    return {
      state: ESTABLISHED,
      basis: `${ordered.basis}; the authority records the withdrawal at ${fmt(revokedAt)} in ${basisSource}, which follows the instant and does not retract the answer given for it`,
      evidence,
      reason: null,
      order: ordered.order,
    };
  }
  const claim =
    instant !== null && revokedAt.getTime() <= instant.getTime()
      ? `the authority records a withdrawal at ${fmt(revokedAt)} in ${basisSource}, at or before the instant ${fmt(instant)}`
      : `the authority records a withdrawal at ${fmt(revokedAt)} in ${basisSource}`;
  const reason =
    ordered.order === ORDER_ABSENT
      ? REASON_MISSING
      : ordered.order === ORDER_INDETERMINATE
        ? REASON_INDETERMINATE
        : ordered.order === ORDER_CONFLICTING
          ? REASON_CONFLICTING
          : REASON_UNRELIABLE;
  return {
    state: NOT_ESTABLISHED,
    basis: `${claim}, and ${ordered.basis}: whether this verifier had applied it when it answered is not established`,
    evidence,
    reason,
    order: ordered.order,
  };
}
