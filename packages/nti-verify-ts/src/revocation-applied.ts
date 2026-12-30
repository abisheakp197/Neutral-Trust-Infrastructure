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
import * as ordering from "./ordering.ts";
import { JsonNumber, type JsonValue } from "./json-strict.ts";

export const SCHEMA = "nti.revocation.application/1";
/** /2 drops the authority's `revoked_at` and adds the committed position. */
export const SCHEMA_V2 = "nti.revocation.application/2";
/**
 * /3 adds the two facts a duration needs and /2 cannot supply: which receipt
 * the application acted on, and which clock domain both readings came from.
 */
export const SCHEMA_V3 = "nti.revocation.application/3";
export const SCHEMAS = [SCHEMA, SCHEMA_V2, SCHEMA_V3];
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
export const REASON_COMMIT_MISSING = "verifier_commit_missing";
export const REASON_COMMIT_INVALID = "verifier_commit_invalid";
export const REASON_MEMBERSHIP_MISSING = "verifier_membership_missing";
export const REASON_CONFLICTING_POSITION = "verifier_position_conflicting";
export const REASON_TIME_POSITION_CONFLICT = "verifier_time_and_position_disagree";
export const REASON_REQUIRE_POSITION = "verifier_position_required";

const ESTABLISHED = "established";
const CONTRADICTED = "contradicted";
const NOT_ESTABLISHED = "not_established";

/** The three answers this module can give; a subset of the report's vocabulary. */
export type OrderingState = typeof ESTABLISHED | typeof CONTRADICTED | typeof NOT_ESTABLISHED;

const TOP_MEMBERS = ["schema", "verifier", "applied_at", "revocation", "provenance", "signature"];
const TOP_MEMBERS_V2 = [...TOP_MEMBERS, "event"];
const TOP_MEMBERS_V3 = [...TOP_MEMBERS_V2, "received", "clock"];
const VERIFIER_MEMBERS = ["id"];
const VERIFIER_MEMBERS_V2 = ["id", "logical_id"];
const EVENT_MEMBERS = ["id", "logical_id", "epoch", "sequence"];
const REVOCATION_MEMBERS = [
  "status_source",
  "status_record_digest",
  "authorization_id",
  "revoked_at",
  "reason_code",
];
const REVOCATION_MEMBERS_V2 = REVOCATION_MEMBERS.filter((name) => name !== "revoked_at");
const PROVENANCE_MEMBERS = ["clock_source", "uncertainty_seconds", "proof_digest"];
const SIGNATURE_MEMBERS = ["alg", "key_id", "value"];
const RECEIVED_MEMBERS = ["digest", "event_id"];
const CLOCK_MEMBERS = ["domain_id", "source", "resolution_ms", "uncertainty_ms"];
/** The clock domains a /3 record may name. */
export const CLOCK_DOMAIN_SOURCES = ["monotonic", "hsm-counter", "timestamp-authority"] as const;

export const isDigest = (value: unknown): boolean =>
  typeof value === "string" && /^sha256:[0-9a-f]{64}$/.test(value);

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
  schema: string | null;
  logicalVerifierId: string | null;
  eventId: string | null;
  epoch: number | null;
  sequence: number | null;
  /** The commit proof for this application, and whether it binds to this record. */
  commit: Record<string, unknown> | null;
  commitOk: boolean | null;
  commitWhy: string;
  /** The signed records this application was built from. */
  documents: Record<string, unknown>[];
  /** /3 only: the receipt this application acted on, and its clock domain. */
  received: Record<string, unknown> | null;
  clock: Record<string, unknown> | null;
  /** The one authentic record the fields above were read from. */
  document: Record<string, unknown> | null;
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
  // /1 keeps the authority's timestamp, /2 and /3 drop it, /3 adds the receipt
  // binding and the clock domain. One integer keeps the three apart.
  const version = record.schema === SCHEMA_V3 ? 3 : record.schema === SCHEMA_V2 ? 2 : 1;
  const v2 = version >= 2;
  const v3 = version >= 3;
  const allowed = v3 ? TOP_MEMBERS_V3 : v2 ? TOP_MEMBERS_V2 : TOP_MEMBERS;
  const unknown = Object.keys(record).filter((name) => !allowed.includes(name));
  if (unknown.length > 0) problems.push(`unknown members ${JSON.stringify(unknown.sort())}`);
  if (!SCHEMAS.includes(String(record.schema))) {
    problems.push(
      `schema is ${JSON.stringify(record.schema ?? null)}, expected one of ${JSON.stringify(SCHEMAS)}`,
    );
  }
  const verifier = obj(record.verifier);
  if (Object.keys(verifier).length === 0) {
    problems.push("verifier is absent or not an object");
  } else {
    const extra = Object.keys(verifier).filter(
      (name) => !(v2 ? VERIFIER_MEMBERS_V2 : VERIFIER_MEMBERS).includes(name),
    );
    if (extra.length > 0) problems.push(`verifier carries unknown members ${JSON.stringify(extra.sort())}`);
    if (!meaningful(verifier.id)) problems.push("verifier.id is absent");
    if (v2 && !meaningful(verifier.logical_id)) {
      problems.push("verifier.logical_id is absent: a committed position belongs to a logical verifier");
    }
  }
  if (parseInstant(record.applied_at) === null) {
    problems.push("applied_at is absent, or is not an RFC 3339 instant with an offset");
  }
  const revocation = obj(record.revocation);
  if (Object.keys(revocation).length === 0) {
    problems.push("revocation is absent or not an object");
  } else {
    const required = v2
      ? ["status_source", "status_record_digest", "authorization_id"]
      : ["status_source", "status_record_digest", "revoked_at", "authorization_id"];
    const missing = required.filter((name) => !(name in revocation));
    if (missing.length > 0) problems.push(`revocation omits ${JSON.stringify(missing.sort())}`);
    const extra = Object.keys(revocation).filter(
      (name) => !(v2 ? REVOCATION_MEMBERS_V2 : REVOCATION_MEMBERS).includes(name),
    );
    if (extra.length > 0) problems.push(`revocation carries unknown members ${JSON.stringify(extra.sort())}`);
    if (!v2 && revocation.revoked_at !== null && parseInstant(revocation.revoked_at) === null) {
      problems.push("revocation.revoked_at is not an RFC 3339 instant with an offset");
    }
  }
  if (v2) {
    const event = obj(record.event);
    if (Object.keys(event).length === 0) {
      problems.push("event is absent or not an object");
    } else {
      const missing = EVENT_MEMBERS.filter((name) => !(name in event));
      if (missing.length > 0) problems.push(`event omits ${JSON.stringify(missing.sort())}`);
      const extra = Object.keys(event).filter((name) => !EVENT_MEMBERS.includes(name));
      if (extra.length > 0) problems.push(`event carries unknown members ${JSON.stringify(extra.sort())}`);
      if (!meaningful(event.id)) problems.push("event.id is absent");
      if (!meaningful(event.logical_id)) problems.push("event.logical_id is absent");
      const epoch = asInteger(event.epoch);
      const sequence = asInteger(event.sequence);
      if (epoch === undefined || epoch < 1) problems.push("event.epoch must be a positive integer");
      if (sequence === undefined || sequence < 1) problems.push("event.sequence must be a positive integer");
    }
  }
  if (v3) {
    const received = obj(record.received);
    if (Object.keys(received).length === 0) {
      problems.push("received is absent: an application that names no receipt has no duration");
    } else {
      const missing = RECEIVED_MEMBERS.filter((name) => !(name in received));
      if (missing.length > 0) problems.push(`received omits ${JSON.stringify(missing.sort())}`);
      const extra = Object.keys(received).filter((name) => !RECEIVED_MEMBERS.includes(name));
      if (extra.length > 0) problems.push(`received carries unknown members ${JSON.stringify(extra.sort())}`);
      if (!isDigest(received.digest)) {
        problems.push("received.digest is not a sha256 digest of the receipt");
      }
      if (!meaningful(received.event_id)) problems.push("received.event_id is absent");
    }
    const clockBlock = obj(record.clock);
    if (Object.keys(clockBlock).length === 0) {
      problems.push("clock is absent: two times with no named clock domain are not a duration");
    } else {
      const missing = CLOCK_MEMBERS.filter((name) => !(name in clockBlock));
      if (missing.length > 0) problems.push(`clock omits ${JSON.stringify(missing.sort())}`);
      const extra = Object.keys(clockBlock).filter((name) => !CLOCK_MEMBERS.includes(name));
      if (extra.length > 0) problems.push(`clock carries unknown members ${JSON.stringify(extra.sort())}`);
      if (!meaningful(clockBlock.domain_id)) {
        problems.push("clock.domain_id is absent: a reading must name the clock it came from");
      }
      if (
        typeof clockBlock.source !== "string" ||
        !(CLOCK_DOMAIN_SOURCES as readonly string[]).includes(clockBlock.source)
      ) {
        problems.push(
          `clock.source ${JSON.stringify(clockBlock.source ?? null)} is not one of ${JSON.stringify([...CLOCK_DOMAIN_SOURCES])}`,
        );
      }
      for (const member of ["resolution_ms", "uncertainty_ms"]) {
        const value = asInteger(clockBlock[member]);
        if (value === undefined || value < 0) problems.push(`clock.${member} must be a non-negative integer`);
      }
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
  // /2 and /3 both drop the authority's timestamp on purpose.
  if (document.schema !== SCHEMA_V2 && document.schema !== SCHEMA_V3 && claimed !== authoritative) {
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
    schema: null,
    logicalVerifierId: null,
    eventId: null,
    epoch: null,
    sequence: null,
    commit: null,
    commitOk: null,
    commitWhy: "",
    documents: [],
    received: null,
    clock: null,
    document: null,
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
    const event = obj(document.event);
    if (Object.keys(event).length > 0 && event.logical_id !== obj(document.verifier).logical_id) {
      application.problems.push(
        `event.logical_id is ${JSON.stringify(event.logical_id ?? null)} and verifier.logical_id is ${JSON.stringify(obj(document.verifier).logical_id ?? null)}: the position would belong to another verifier`,
      );
      continue;
    }
    authentic.push(document);
  }
  if (authentic.length === 0) {
    application.why = application.problems.length > 0 ? application.problems.join("; ") : "no record was supplied";
    return application;
  }
  const times: Date[] = [];
  const positions: Array<[number, number]> = [];
  for (const document of authentic) {
    const moment = parseInstant(document.applied_at) as Date;
    if (!times.some((seen) => seen.getTime() === moment.getTime())) times.push(moment);
    const event = obj(document.event);
    if (Object.keys(event).length > 0) {
      const position: [number, number] = [
        asInteger(event.epoch) ?? 0,
        asInteger(event.sequence) ?? 0,
      ];
      if (!positions.some(([epoch, sequence]) => epoch === position[0] && sequence === position[1])) {
        positions.push(position);
      }
    }
  }
  if (positions.length > 1) {
    application.problems.push(
      "two authentic records name different committed positions (" +
        positions.map(([epoch, sequence]) => `epoch ${epoch} sequence ${sequence}`).join(", ") +
        "), so which one the log committed is not established",
    );
    application.why = application.problems.join("; ");
    return application;
  }
  const first = authentic[0] as Record<string, unknown>;
  application.verified = true;
  application.verifierId = String(obj(first.verifier).id);
  application.clockSource = String(obj(first.provenance).clock_source);
  application.proofDigest = (obj(first.provenance).proof_digest as string | undefined) ?? null;
  application.uncertaintySeconds = Math.max(
    ...authentic.map((document) => asInteger(obj(document.provenance).uncertainty_seconds) ?? 0),
  );
  application.documents = authentic;
  application.document = first;
  application.received = Object.keys(obj(first.received)).length > 0 ? obj(first.received) : null;
  application.clock = Object.keys(obj(first.clock)).length > 0 ? obj(first.clock) : null;
  application.times = times;
  application.appliedAt = times[0] as Date;
  application.schema = (first.schema as string | undefined) ?? null;
  if (positions.length > 0) {
    application.logicalVerifierId = String(obj(first.event).logical_id);
    application.eventId = String(obj(first.event).id);
    application.epoch = positions[0]?.[0] ?? null;
    application.sequence = positions[0]?.[1] ?? null;
  }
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

export interface ConcludeOptions {
  decisionCommit?: Record<string, unknown> | null;
  decisionProblem?: string | null;
  membership?: ordering.Membership | null;
  keys?: Record<string, Uint8Array> | null;
  checkpoint?: Record<string, unknown> | null;
  requirePosition?: boolean;
}

/** The order this record's own clock states without a tie; null when tied. */
export function strictOrderAt(
  application: OrderedApplication | null,
  instant: Date | null,
): string | null {
  if (application === null || !application.verified || application.appliedAt === null || instant === null) {
    return null;
  }
  const applied = application.appliedAt.getTime();
  const window = application.uncertaintySeconds * 1000;
  if (applied + window < instant.getTime()) return APPLIED_BEFORE;
  if (applied - window > instant.getTime()) return APPLIED_AFTER;
  return null;
}

/**
 * Bind a commit proof to an application record, checking every tie between them.
 *
 * The record claims a position; only this call turns the claim into evidence.
 */
export function attachCommit(
  application: OrderedApplication,
  commit: unknown,
  membership: ordering.Membership | null,
  keys: Record<string, Uint8Array> | null,
): void {
  application.commit = (commit ?? null) as Record<string, unknown> | null;
  application.commitOk = false;
  if (!application.verified) {
    application.commitWhy = "the record it is supposed to prove did not verify";
    return;
  }
  if (membership === null) {
    application.commitWhy =
      "no membership was supplied, so no replica set can be held to the position";
    return;
  }
  const checked = ordering.checkCommit(commit, membership, keys ?? {});
  if (!checked.ok) {
    application.commitWhy = ordering.why(checked);
    return;
  }
  const entry = obj((application.commit as Record<string, unknown>).entry);
  const problems: string[] = [];
  if (entry.kind !== ordering.KIND_REVOCATION_APPLIED) {
    problems.push(
      `the committed event is ${JSON.stringify(entry.kind ?? null)}, not ${JSON.stringify(ordering.KIND_REVOCATION_APPLIED)}`,
    );
  }
  if (application.logicalVerifierId !== null && entry.logical_verifier_id !== application.logicalVerifierId) {
    problems.push("the committed event belongs to another logical verifier");
  }
  if (application.eventId !== null && entry.event_id !== application.eventId) {
    problems.push(
      `the committed event is ${JSON.stringify(entry.event_id ?? null)} and the record names ${JSON.stringify(application.eventId)}`,
    );
  }
  if (
    application.sequence !== null &&
    (asInteger(entry.sequence) !== application.sequence || asInteger(entry.epoch) !== application.epoch)
  ) {
    problems.push(
      `the commit places the event at epoch ${asInteger(entry.epoch) ?? "?"} sequence ${asInteger(entry.sequence) ?? "?"} and the record claims epoch ${application.epoch} sequence ${application.sequence}`,
    );
  }
  const documents = application.documents;
  if (documents.length > 0) {
    const recordDigest =
      "sha256:" + createHash("sha256").update(canonicalBytes(documents[0] as JsonValue)).digest("hex");
    if (entry.record_digest !== recordDigest) {
      problems.push(
        `the committed record digest is ${JSON.stringify(entry.record_digest ?? null)} and this signed record hashes to ${JSON.stringify(recordDigest)}`,
      );
    }
    const named = obj(obj(documents[0]).revocation).status_record_digest;
    if (named !== undefined && entry.subject_digest !== named) {
      problems.push(
        `the committed subject is ${JSON.stringify(entry.subject_digest ?? null)} and the record applied the status statement ${JSON.stringify(named)}`,
      );
    }
  }
  if (problems.length > 0) {
    application.commitWhy = problems.join("; ");
    return;
  }
  application.commitOk = true;
  application.commitWhy = `committed at epoch ${entry.epoch} sequence ${entry.sequence} by ${checked.signers.length} of ${membership.total} replicas (${checked.signers.join(", ")})`;
}

/**
 * Check that a decision commit is *this* receipt's decision, then return it.
 *
 * The binding is the receipt's digest: the committed event must be an
 * `authorization.decision` whose `record_digest` is the digest of the receipt
 * being evaluated.
 */
export function bindDecision(
  commit: unknown,
  receipt: Record<string, unknown>,
  membership: ordering.Membership | null,
  keys: Record<string, Uint8Array> | null,
): { commit: Record<string, unknown> | null; problem: string | null } {
  if (commit === undefined || commit === null) return { commit: null, problem: null };
  if (membership === null) {
    return {
      commit: null,
      problem:
        "a decision commit was supplied and no verifier membership was given, so it cannot be attributed to a replica set",
    };
  }
  const checked = ordering.checkCommit(commit, membership, keys ?? {});
  if (!checked.ok) {
    return { commit: null, problem: `the decision commit does not verify: ${ordering.why(checked)}` };
  }
  const entry = obj((commit as Record<string, unknown>).entry);
  if (entry.kind !== ordering.KIND_AUTHORIZATION_DECISION) {
    return {
      commit: null,
      problem: `the committed event is ${JSON.stringify(entry.kind ?? null)}, not ${JSON.stringify(ordering.KIND_AUTHORIZATION_DECISION)}`,
    };
  }
  const digest =
    "sha256:" + createHash("sha256").update(canonicalBytes(receipt as JsonValue)).digest("hex");
  if (entry.record_digest !== digest) {
    return {
      commit: null,
      problem: `the committed decision is ${JSON.stringify(entry.record_digest ?? null)} and this receipt hashes to ${JSON.stringify(digest)}: the position belongs to another decision`,
    };
  }
  return { commit: commit as Record<string, unknown>, problem: null };
}

function concludeByPosition(
  application: OrderedApplication | null,
  instant: Date | null,
  revokedAt: Date | null,
  options: ConcludeOptions,
): Conclusion {
  const evidence = [`revoked_at_claim=${fmt(revokedAt)}`, `instant=${fmt(instant)}`];
  const membership = options.membership ?? null;
  const decisionCommit = options.decisionCommit ?? null;
  if (options.decisionProblem !== undefined && options.decisionProblem !== null) {
    return {
      state: NOT_ESTABLISHED,
      basis: options.decisionProblem,
      evidence,
      reason: REASON_COMMIT_INVALID,
      order: ORDER_INDETERMINATE,
    };
  }
  if (application === null || !application.verified) {
    return {
      state: NOT_ESTABLISHED,
      basis:
        "a committed position was required for this revocation and no usable application record was supplied: " +
        (application !== null && application.why !== "" ? application.why : "none was supplied"),
      evidence: [...evidence, "revocation_application=absent"],
      reason: REASON_COMMIT_MISSING,
      order: ORDER_INDETERMINATE,
    };
  }
  if (application.commit === null) {
    return {
      state: NOT_ESTABLISHED,
      basis: `the receiver's record claims epoch ${application.epoch} sequence ${application.sequence} and no commit proof was supplied for it, so the claim is unbacked`,
      evidence: [
        ...evidence,
        `revocation_application_claim=epoch${application.epoch}/seq${application.sequence}`,
      ],
      reason: REASON_COMMIT_MISSING,
      order: ORDER_INDETERMINATE,
    };
  }
  if (decisionCommit === null) {
    return {
      state: NOT_ESTABLISHED,
      basis:
        "the revocation application has a committed position and the decision has none, so the two cannot be ordered against each other",
      evidence,
      reason: REASON_COMMIT_MISSING,
      order: ORDER_INDETERMINATE,
    };
  }
  if (membership === null) {
    return {
      state: NOT_ESTABLISHED,
      basis:
        "no verifier membership was supplied, so neither commit can be attributed to a replica set",
      evidence,
      reason: REASON_MEMBERSHIP_MISSING,
      order: ORDER_INDETERMINATE,
    };
  }
  if (application.commitOk !== true) {
    return {
      state: NOT_ESTABLISHED,
      basis:
        "the commit proof supplied for the revocation application does not verify: " +
        (application.commitWhy === "" ? "it did not verify" : application.commitWhy),
      evidence,
      reason: REASON_COMMIT_INVALID,
      order: ORDER_INDETERMINATE,
    };
  }
  const result = ordering.order(
    application.commit,
    decisionCommit,
    membership,
    options.keys ?? {},
    options.checkpoint ?? undefined,
  );
  const allEvidence = [...evidence, ...result.evidence, `position_order=${result.state}`];
  if (result.reason !== null) allEvidence.push(`position_reason=${result.reason}`);

  if (result.state === ordering.ORDER_BEFORE || result.state === ordering.ORDER_AFTER) {
    const positionalWord = result.state === ordering.ORDER_BEFORE ? APPLIED_BEFORE : APPLIED_AFTER;
    const strict = strictOrderAt(application, instant);
    if (strict !== null && strict !== positionalWord) {
      return {
        state: NOT_ESTABLISHED,
        basis: `the record's own clock places the application ${strict.replace("_instant", "")} the instant, and the log's committed position (${result.basis}) says otherwise; neither is discarded here`,
        evidence: [...allEvidence, `record_time_order=${strict}`, `position_order=${result.state}`],
        reason: REASON_TIME_POSITION_CONFLICT,
        order: ORDER_CONFLICTING,
      };
    }
    if (result.state === ordering.ORDER_BEFORE) {
      return {
        state: CONTRADICTED,
        basis: `${result.basis}; the grant the decision relied on had already been withdrawn in this verifier's committed history when the decision was committed`,
        evidence: allEvidence,
        reason: null,
        order: APPLIED_BEFORE,
      };
    }
    return {
      state: ESTABLISHED,
      basis: `${result.basis}; the withdrawal was committed after the decision and does not retract the answer given for that instant`,
      evidence: allEvidence,
      reason: null,
      order: APPLIED_AFTER,
    };
  }
  if (result.state === ordering.ORDER_CONFLICTING) {
    return {
      state: NOT_ESTABLISHED,
      basis: result.basis,
      evidence: allEvidence,
      reason: REASON_CONFLICTING_POSITION,
      order: ORDER_CONFLICTING,
    };
  }
  const reasonMap: Record<string, string> = {
    [ordering.REASON_CROSS_EPOCH]: REASON_INDETERMINATE,
    [ordering.REASON_WRONG_VERIFIER]: REASON_INDETERMINATE,
    [ordering.REASON_SAME_EVENT]: REASON_INDETERMINATE,
    [ordering.REASON_QUORUM]: REASON_COMMIT_INVALID,
    [ordering.REASON_MISSING]: REASON_COMMIT_MISSING,
    [ordering.REASON_CHECKPOINT]: REASON_COMMIT_INVALID,
    [ordering.REASON_ANCHOR]: REASON_COMMIT_INVALID,
    [ordering.REASON_HISTORY]: REASON_COMMIT_INVALID,
  };
  return {
    state: NOT_ESTABLISHED,
    basis: result.basis,
    evidence: allEvidence,
    reason: reasonMap[result.reason ?? ""] ?? REASON_COMMIT_INVALID,
    order: ORDER_INDETERMINATE,
  };
}

/**
 * The dimension state for "was the grant live at `instant`".
 *
 * Two orderings exist and are not interchangeable: a committed position, which a
 * deployment with replicas orders by and which is checked first, and this
 * verifier's own signed `applied_at`, which survives for evidence that predates
 * positions. The authority's `revoked_at` is quoted and never ordered by; before
 * this change a revocation the authority placed after the instant made the
 * dimension `established`, and that inference is gone.
 */
export function conclude(
  revokedAt: Date | null,
  instant: Date | null,
  application: OrderedApplication | null,
  basisSource: string,
  options: ConcludeOptions = {},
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
  const wantsPosition =
    (options.decisionCommit ?? null) !== null ||
    (options.decisionProblem ?? null) !== null ||
    (application !== null && application.commit !== null);
  if (wantsPosition || options.requirePosition === true) {
    return concludeByPosition(application, instant, revokedAt, options);
  }
  const ordered =
    application === null
      ? {
          order: ORDER_ABSENT,
          basis:
            "no revocation-application record was supplied, so when this verifier applied the revocation is not established",
        }
      : orderAt(application, instant);
  const evidence = [`instant=${fmt(instant)}`, `revocation_application=${ordered.order}`];
  if (ordered.order === APPLIED_BEFORE) {
    return {
      state: CONTRADICTED,
      basis: `${ordered.basis}; the grant the decision relied on was one this verifier had already withdrawn by the instant it answered for`,
      evidence,
      reason: null,
      order: ordered.order,
    };
  }
  if (ordered.order === APPLIED_AFTER) {
    return {
      state: ESTABLISHED,
      basis: `${ordered.basis}; the withdrawal happened after the instant the decision answers for and does not retract that answer`,
      evidence,
      reason: null,
      order: ordered.order,
    };
  }
  const reason =
    ordered.order === ORDER_ABSENT
      ? REASON_MISSING
      : ordered.order === ORDER_INDETERMINATE
        ? REASON_INDETERMINATE
        : ordered.order === ORDER_CONFLICTING
          ? REASON_CONFLICTING
          : REASON_UNRELIABLE;
  const claim =
    instant !== null && revokedAt.getTime() <= instant.getTime()
      ? `the authority records a withdrawal at ${fmt(revokedAt)} in ${basisSource}, at or before the instant ${fmt(instant)}`
      : `the authority records a withdrawal at ${fmt(revokedAt)} in ${basisSource}`;
  return {
    state: NOT_ESTABLISHED,
    basis: `${claim}, and ${ordered.basis}: whether this verifier had applied it when it answered is not established`,
    evidence,
    reason,
    order: ordered.order,
  };
}
