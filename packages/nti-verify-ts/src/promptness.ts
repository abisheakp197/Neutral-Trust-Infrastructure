/**
 * How long a verifier held a revocation before it acted on it.
 *
 * This file is the TypeScript counterpart of
 * `nti_conformance/revocation_promptness.py`; the two are compared by the
 * promptness parity suite, so the answer each gives for a case is the same.
 *
 * Two questions live next to each other and are never merged:
 *
 *   order       did the verifier apply the revocation before or after it made a
 *               particular decision? Committed positions answer this.
 *   promptness  how long did the verifier hold a revocation it had accepted,
 *               against the maximum delay its profile allows? Only two readings
 *               from one named clock domain answer this.
 *
 * A position says which event came first, never how many seconds lay between
 * them, and a wall clock is not a duration unless both readings name the same
 * clock. Readings from two domains are never subtracted here: nothing
 * establishes that two machines' seconds are the same seconds.
 *
 * A promptness answer never reorders events and never changes an authorization
 * answer. A missed bound is reported beside the decision, not inside it.
 */

import { createHash } from "node:crypto";

import { canonicalBytes } from "./canonical.ts";
import { JsonNumber, type JsonValue } from "./json-strict.ts";
import * as ordering from "./ordering.ts";
import * as applied from "./revocation-applied.ts";

export const RECEIPT = "nti.revocation.receipt/1";
export const PROFILE = "nti.promptness.profile/1";
export const REPORT = "nti.promptness.report/1";
export const ALG = applied.ALG;

export const CLOCK_SOURCES = applied.CLOCK_DOMAIN_SOURCES;
export const MONOTONIC_SOURCES = ["monotonic", "hsm-counter"] as const;

export const WITHIN = "within";
export const EXCEEDED = "exceeded";
export const NOT_EVALUABLE = "not_evaluable";
export const BOUND_UNSET = "bound_unset";
export const RESULTS = [WITHIN, EXCEEDED, NOT_EVALUABLE, BOUND_UNSET] as const;
export type PromptnessResult = (typeof RESULTS)[number];

const ESTABLISHED = "established";
const CONTRADICTED = "contradicted";
const NOT_ESTABLISHED = "not_established";
export type PromptnessState = typeof ESTABLISHED | typeof CONTRADICTED | typeof NOT_ESTABLISHED;

export const DIMENSIONS = [
  "receipt_authenticity",
  "application_authenticity",
  "event_binding",
  "event_order",
  "clock_comparability",
  "application_delay",
] as const;

export const REASON_NO_RECEIPT = "promptness_receipt_missing";
export const REASON_RECEIPT_UNRELIABLE = "promptness_receipt_unreliable";
export const REASON_NO_APPLICATION = "promptness_application_missing";
export const REASON_APPLICATION_UNRELIABLE = "promptness_application_unreliable";
export const REASON_LEGACY_APPLICATION = "promptness_application_has_no_receipt";
export const REASON_WRONG_VERIFIER = "promptness_verifier_mismatch";
export const REASON_BINDING = "promptness_receipt_application_mismatch";
export const REASON_CLOCK_DOMAIN = "promptness_clock_domain_mismatch";
export const REASON_CLOCK_SOURCE = "promptness_clock_source_mismatch";
export const REASON_NEGATIVE = "promptness_negative_duration";
export const REASON_UNCERTAIN = "promptness_uncertainty_spans_bound";
export const REASON_EXCEEDED = "promptness_delay_exceeded";
export const REASON_ORDER = "promptness_events_out_of_order";
export const REASON_ORDER_MISSING = "promptness_commit_missing";
export const REASON_ORDER_INVALID = "promptness_commit_invalid";
export const REASON_ORDER_EPOCH = "promptness_cross_epoch";
export const REASON_BOUND = "promptness_bound_unset";
export const REASON_DUPLICATE = "promptness_duplicate_event";

const TOP_MEMBERS = [
  "schema",
  "verifier",
  "received_at",
  "revocation",
  "event",
  "clock",
  "provenance",
  "signature",
];
const VERIFIER_MEMBERS = ["id", "logical_id", "replica"];
const REVOCATION_MEMBERS = ["status_source", "status_record_digest", "authorization_id", "reason_code"];
const EVENT_MEMBERS = ["id", "logical_id", "epoch", "sequence"];
const CLOCK_MEMBERS = ["domain_id", "source", "resolution_ms", "uncertainty_ms"];
const PROVENANCE_MEMBERS = ["clock_source"];
const SIGNATURE_MEMBERS = ["alg", "key_id", "value"];
const PROFILE_MEMBERS = ["schema", "profile", "maximum_application_delay_seconds", "requires"];
const PROFILE_REQUIRES_MEMBERS = ["committed_order", "shared_clock_domain"];

const obj = (value: unknown): Record<string, unknown> =>
  value !== null && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {};
const meaningful = (value: unknown): boolean => typeof value === "string" && value.trim() !== "";
const asInteger = (value: unknown): number | undefined => {
  if (value instanceof JsonNumber) return value.isInteger ? value.value : undefined;
  if (typeof value === "number" && Number.isInteger(value)) return value;
  return undefined;
};
/** A number read through the strict parser arrives wrapped; unwrap it. */
const asNumber = (value: unknown, fallback = 0): number => {
  if (value instanceof JsonNumber) return value.value;
  if (typeof value === "number" && !Number.isNaN(value)) return value;
  return fallback;
};

export function receiptDigest(document: Record<string, unknown>): string {
  return "sha256:" + createHash("sha256").update(canonicalBytes(document as JsonValue)).digest("hex");
}

export function receiptBody(document: Record<string, unknown>): Uint8Array {
  return applied.body(document);
}

export interface Claim {
  state: PromptnessState;
  basis: string;
  evidence: string[];
}

export interface Receipt {
  document: Record<string, unknown> | null;
  verified: boolean;
  why: string;
  problems: string[];
  verifierId: string | null;
  logicalVerifierId: string | null;
  replicaId: string | null;
  receivedAt: Date | null;
  clock: Record<string, unknown> | null;
  revocation: Record<string, unknown> | null;
  eventId: string | null;
  epoch: number | null;
  sequence: number | null;
  commit: Record<string, unknown> | null;
  commitOk: boolean | null;
  commitWhy: string;
}

const emptyReceipt = (): Receipt => ({
  document: null,
  verified: false,
  why: "",
  problems: [],
  verifierId: null,
  logicalVerifierId: null,
  replicaId: null,
  receivedAt: null,
  clock: null,
  revocation: null,
  eventId: null,
  epoch: null,
  sequence: null,
  commit: null,
  commitOk: null,
  commitWhy: "",
});

function receiptProblems(document: unknown): string[] {
  if (document === null || typeof document !== "object" || Array.isArray(document)) {
    return ["the receipt is not an object"];
  }
  const record = document as Record<string, unknown>;
  const problems: string[] = [];
  if (record.schema !== RECEIPT) {
    problems.push(`schema is ${JSON.stringify(record.schema ?? null)}, expected ${JSON.stringify(RECEIPT)}`);
  }
  const unknown = Object.keys(record).filter((name) => !TOP_MEMBERS.includes(name));
  if (unknown.length > 0) problems.push(`unknown members ${JSON.stringify(unknown.sort())}`);
  const verifier = obj(record.verifier);
  if (Object.keys(verifier).length === 0) {
    problems.push("verifier is absent or not an object");
  } else {
    const extra = Object.keys(verifier).filter((name) => !VERIFIER_MEMBERS.includes(name));
    if (extra.length > 0) problems.push(`verifier carries unknown members ${JSON.stringify(extra.sort())}`);
    for (const member of VERIFIER_MEMBERS) {
      if (!meaningful(verifier[member])) problems.push(`verifier.${member} is absent`);
    }
  }
  if (applied.parseInstant(record.received_at) === null) {
    problems.push("received_at is absent, or is not an RFC 3339 instant with an offset");
  }
  const revocation = obj(record.revocation);
  if (Object.keys(revocation).length === 0) {
    problems.push("revocation is absent or not an object");
  } else {
    const required = ["status_source", "status_record_digest", "authorization_id"];
    const missing = required.filter((name) => !(name in revocation));
    if (missing.length > 0) problems.push(`revocation omits ${JSON.stringify(missing.sort())}`);
    const extra = Object.keys(revocation).filter((name) => !REVOCATION_MEMBERS.includes(name));
    if (extra.length > 0) problems.push(`revocation carries unknown members ${JSON.stringify(extra.sort())}`);
    if (!meaningful(revocation.status_source)) problems.push("revocation.status_source is absent");
  }
  const event = obj(record.event);
  if (Object.keys(event).length === 0) {
    problems.push("event is absent: a receipt that cannot be committed cannot be ordered");
  } else {
    const missing = EVENT_MEMBERS.filter((name) => !(name in event));
    if (missing.length > 0) problems.push(`event omits ${JSON.stringify(missing.sort())}`);
    const extra = Object.keys(event).filter((name) => !EVENT_MEMBERS.includes(name));
    if (extra.length > 0) problems.push(`event carries unknown members ${JSON.stringify(extra.sort())}`);
    if (!meaningful(event.id)) problems.push("event.id is absent");
    for (const member of ["epoch", "sequence"]) {
      const value = asInteger(event[member]);
      if (value === undefined || value < 1) problems.push(`event.${member} must be a positive integer`);
    }
    if (Object.keys(verifier).length > 0 && event.logical_id !== verifier.logical_id) {
      problems.push(
        `event.logical_id is ${JSON.stringify(event.logical_id ?? null)} and verifier.logical_id is ${JSON.stringify(verifier.logical_id ?? null)}: the position would belong to another verifier`,
      );
    }
  }
  const clock = obj(record.clock);
  if (Object.keys(clock).length === 0) {
    problems.push("clock is absent: a reading with no named clock is not a measurement");
  } else {
    const missing = CLOCK_MEMBERS.filter((name) => !(name in clock));
    if (missing.length > 0) problems.push(`clock omits ${JSON.stringify(missing.sort())}`);
    const extra = Object.keys(clock).filter((name) => !CLOCK_MEMBERS.includes(name));
    if (extra.length > 0) problems.push(`clock carries unknown members ${JSON.stringify(extra.sort())}`);
    if (!meaningful(clock.domain_id)) problems.push("clock.domain_id is absent");
    if (typeof clock.source !== "string" || !(CLOCK_SOURCES as readonly string[]).includes(clock.source)) {
      problems.push(
        `clock.source ${JSON.stringify(clock.source ?? null)} is not one of ${JSON.stringify([...CLOCK_SOURCES])}`,
      );
    }
    for (const member of ["resolution_ms", "uncertainty_ms"]) {
      const value = asInteger(clock[member]);
      if (value === undefined || value < 0) problems.push(`clock.${member} must be a non-negative integer`);
    }
  }
  const provenance = obj(record.provenance);
  if (Object.keys(provenance).length === 0) {
    problems.push("provenance is absent or not an object");
  } else {
    const extra = Object.keys(provenance).filter((name) => !PROVENANCE_MEMBERS.includes(name));
    if (extra.length > 0) problems.push(`provenance carries unknown members ${JSON.stringify(extra.sort())}`);
  }
  const signature = record.signature;
  if (signature === null || typeof signature !== "object" || Array.isArray(signature)) {
    problems.push("signature is absent: an unsigned receipt is not evidence");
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

export interface ReceiptOptions {
  keys?: Record<string, Uint8Array> | null;
  publicKey?: Uint8Array | null;
  expectedVerifierId?: string | null;
  expectedLogicalVerifierId?: string | null;
  statusRecord?: Record<string, unknown> | null;
}

export type Verify = (alg: string, key: Uint8Array, sigHex: string, message: Uint8Array) => boolean;

export function loadReceipt(document: unknown, verify: Verify, options: ReceiptOptions = {}): Receipt {
  const receipt = emptyReceipt();
  if (document !== null && typeof document === "object" && !Array.isArray(document)) {
    receipt.document = document as Record<string, unknown>;
  }
  const problems = receiptProblems(document);
  if (problems.length > 0) {
    receipt.problems.push(...problems);
    receipt.why = problems.join("; ");
    return receipt;
  }
  const record = document as Record<string, unknown>;
  const signature = obj(record.signature);
  let publicKey = options.publicKey ?? null;
  if (publicKey === null && options.keys) {
    publicKey = options.keys[String(signature.key_id)] ?? null;
  }
  if (publicKey === null) {
    receipt.problems.push(
      `no key was supplied for the signer ${JSON.stringify(signature.key_id ?? null)}, so the receipt's time is not authenticated`,
    );
    receipt.why = receipt.problems.join("; ");
    return receipt;
  }
  if (signature.key_id !== applied.keyId(publicKey)) {
    receipt.problems.push(
      `signature.key_id is ${JSON.stringify(signature.key_id ?? null)} and the supplied key is ${JSON.stringify(applied.keyId(publicKey))}: the receipt names a key that is not the one presented`,
    );
    receipt.why = receipt.problems.join("; ");
    return receipt;
  }
  const signatureHex = String(signature.value ?? "");
  if (!/^[0-9a-fA-F]+$/.test(signatureHex)) {
    receipt.problems.push("signature.value is not hex");
    receipt.why = receipt.problems.join("; ");
    return receipt;
  }
  if (!verify(String(signature.alg), publicKey, signatureHex, receiptBody(record))) {
    receipt.problems.push("signature does not verify over the receipt body");
    receipt.why = receipt.problems.join("; ");
    return receipt;
  }
  const verifierId = String(obj(record.verifier).id);
  if (options.expectedVerifierId != null && verifierId !== options.expectedVerifierId) {
    receipt.problems.push(
      `the receipt was issued by ${JSON.stringify(verifierId)} and this receiver is ${JSON.stringify(options.expectedVerifierId)}: another verifier's receipt measures that verifier's delay`,
    );
    receipt.why = receipt.problems.join("; ");
    return receipt;
  }
  const logical = String(obj(record.verifier).logical_id);
  if (options.expectedLogicalVerifierId != null && logical !== options.expectedLogicalVerifierId) {
    receipt.problems.push(
      `the receipt names logical verifier ${JSON.stringify(logical)} and the application names ${JSON.stringify(options.expectedLogicalVerifierId)}`,
    );
    receipt.why = receipt.problems.join("; ");
    return receipt;
  }
  const statusRecord = options.statusRecord ?? null;
  if (statusRecord !== null) {
    const named = obj(record.revocation);
    const expectedSource = statusRecord.status_source ?? statusRecord.source ?? null;
    if (expectedSource !== null && named.status_source !== expectedSource) {
      receipt.problems.push(
        `the receipt names status source ${JSON.stringify(named.status_source ?? null)} and the statement held is from ${JSON.stringify(expectedSource)}`,
      );
    }
    const expectedDigest = applied.statementDigest(statusRecord);
    if (named.status_record_digest !== expectedDigest) {
      receipt.problems.push(
        `the receipt names statement ${JSON.stringify(named.status_record_digest ?? null)} and the statement held digests to ${JSON.stringify(expectedDigest)}`,
      );
    }
    if (receipt.problems.length > 0) {
      receipt.why = receipt.problems.join("; ");
      return receipt;
    }
  }
  receipt.verified = true;
  receipt.verifierId = verifierId;
  receipt.logicalVerifierId = logical;
  receipt.replicaId = String(obj(record.verifier).replica);
  receipt.receivedAt = applied.parseInstant(record.received_at);
  receipt.clock = obj(record.clock);
  receipt.revocation = obj(record.revocation);
  const event = obj(record.event);
  receipt.eventId = String(event.id);
  receipt.epoch = asInteger(event.epoch) ?? null;
  receipt.sequence = asInteger(event.sequence) ?? null;
  receipt.why = `signature verifies under ${applied.keyId(publicKey)}`;
  return receipt;
}

/** Check a set of receipts that should all describe one acceptance. */
export function loadReceipts(documents: unknown, verify: Verify, options: ReceiptOptions = {}): Receipt {
  const list = Array.isArray(documents) ? documents : documents == null ? [] : [documents];
  if (list.length === 0) return loadReceipt(null, verify, options);
  const loaded = list.map((document) => loadReceipt(document, verify, options));
  const good = loaded.filter((item) => item.verified);
  if (good.length === 0) {
    const first = loaded[0] as Receipt;
    for (const other of loaded.slice(1)) first.problems.push(...other.problems);
    if (first.problems.length > 0) first.why = first.problems.join("; ");
    return first;
  }
  if (good.length > 1) {
    const times = new Set(good.map((item) => item.receivedAt?.getTime()));
    const events = new Set(good.map((item) => item.eventId));
    if (times.size > 1 || events.size > 1) {
      const merged = good[0] as Receipt;
      merged.verified = false;
      // A refused receipt must not be readable as a time.
      merged.receivedAt = null;
      merged.eventId = null;
      merged.problems.push(
        `${good.length} authentic receipts describe this acceptance and disagree about ${
          times.size > 1 ? "when it happened" : "which event it is"
        }: ` + good.map((item) => String(item.receivedAt?.toISOString())).sort().join(", "),
      );
      merged.why = merged.problems.join("; ");
      merged.problems.push(REASON_DUPLICATE);
      return merged;
    }
  }
  return good[0] as Receipt;
}

/** Check one `nti.verifier.commit/1` against the record it claims to prove. */
export function bindCommit(
  document: Record<string, unknown>,
  kind: string,
  commit: unknown,
  membership: ordering.Membership | null,
  keys: Record<string, Uint8Array>,
): { commit: Record<string, unknown> | null; problem: string | null } {
  if (commit === undefined || commit === null) return { commit: null, problem: "no commit proof was supplied" };
  if (membership === null) {
    return {
      commit: null,
      problem: "a commit was supplied and no verifier membership was given, so it is unattributable",
    };
  }
  const checked = ordering.checkCommit(commit, membership, keys);
  if (!checked.ok) {
    return { commit: null, problem: `the commit does not verify: ${ordering.why(checked)}` };
  }
  const entry = obj(obj(commit).entry);
  if (entry.kind !== kind) {
    return { commit: null, problem: `the committed event is ${JSON.stringify(entry.kind ?? null)}, not ${JSON.stringify(kind)}` };
  }
  const expected = receiptDigest(document);
  if (entry.record_digest !== expected) {
    return {
      commit: null,
      problem: `the committed event refers to ${JSON.stringify(entry.record_digest ?? null)} and this record digests to ${JSON.stringify(expected)}: the position belongs to another record`,
    };
  }
  return { commit: commit as Record<string, unknown>, problem: null };
}

export interface Profile {
  document: Record<string, unknown> | null;
  maximumSeconds: number | null;
  committedOrder: boolean;
  sharedClockDomain: boolean;
  problems: string[];
  digest: string | null;
}

export function profileDocument(
  maximumApplicationDelaySeconds: number | null,
  options: { name?: string; committedOrder?: boolean; sharedClockDomain?: boolean } = {},
): Record<string, unknown> {
  return {
    schema: PROFILE,
    profile: options.name ?? "nti.revocation.promptness/1",
    maximum_application_delay_seconds: maximumApplicationDelaySeconds,
    requires: {
      committed_order: options.committedOrder ?? true,
      shared_clock_domain: options.sharedClockDomain ?? true,
    },
  };
}

export function loadProfile(document: unknown = null): Profile {
  const profile: Profile = {
    document: document !== null && typeof document === "object" && !Array.isArray(document)
      ? (document as Record<string, unknown>)
      : null,
    maximumSeconds: null,
    committedOrder: true,
    sharedClockDomain: true,
    problems: [],
    digest: null,
  };
  if (document === null || document === undefined) {
    profile.problems.push("no promptness profile was supplied, so no maximum delay is defined");
    return profile;
  }
  if (profile.document === null) {
    profile.problems.push("the profile is not an object");
    return profile;
  }
  const record = profile.document;
  profile.digest =
    "sha256:" + createHash("sha256").update(canonicalBytes(record as JsonValue)).digest("hex");
  if (record.schema !== PROFILE) {
    profile.problems.push(`schema is ${JSON.stringify(record.schema ?? null)}, expected ${JSON.stringify(PROFILE)}`);
  }
  const unknown = Object.keys(record).filter((name) => !PROFILE_MEMBERS.includes(name));
  if (unknown.length > 0) profile.problems.push(`unknown members ${JSON.stringify(unknown.sort())}`);
  const requires = record.requires;
  if (requires !== undefined && requires !== null) {
    if (typeof requires !== "object" || Array.isArray(requires)) {
      profile.problems.push("requires is not an object");
    } else {
      const gate = requires as Record<string, unknown>;
      const extra = Object.keys(gate).filter((name) => !PROFILE_REQUIRES_MEMBERS.includes(name));
      if (extra.length > 0) profile.problems.push(`requires carries unknown members ${JSON.stringify(extra.sort())}`);
      for (const member of PROFILE_REQUIRES_MEMBERS) {
        if (member in gate && typeof gate[member] !== "boolean") {
          profile.problems.push(`requires.${member} must be true or false`);
        }
      }
      if (typeof gate.committed_order === "boolean") profile.committedOrder = gate.committed_order;
      if (typeof gate.shared_clock_domain === "boolean") profile.sharedClockDomain = gate.shared_clock_domain;
    }
  }
  const raw = record.maximum_application_delay_seconds;
  const bound = raw instanceof JsonNumber ? raw.value : raw;
  if (bound !== null && bound !== undefined) {
    if (typeof bound !== "number" || Number.isNaN(bound)) {
      profile.problems.push("maximum_application_delay_seconds must be a number or null");
    } else if (bound < 0) {
      profile.problems.push("maximum_application_delay_seconds must not be negative");
    } else {
      profile.maximumSeconds = bound;
    }
  }
  return profile;
}

export interface Promptness {
  result: PromptnessResult;
  claims: Record<string, Claim>;
  elapsedSeconds: number | null;
  elapsedLower: number | null;
  elapsedUpper: number | null;
  maximumSeconds: number | null;
  reasons: string[];
  notes: string[];
  receipt: Receipt | null;
  application: applied.OrderedApplication | null;
  profile: Profile;
}

export interface EvaluateOptions {
  receivedCommit?: Record<string, unknown> | null;
  appliedCommit?: Record<string, unknown> | null;
  membership?: ordering.Membership | null;
  /** The replica public keys the commits are checked against. */
  keys?: Record<string, Uint8Array>;
}

export function evaluate(
  receipt: Receipt | null,
  application: applied.OrderedApplication | null,
  profile: Profile | null = null,
  options: EvaluateOptions = {},
): Promptness {
  const gate = profile ?? loadProfile(null);
  const answer: Promptness = {
    result: NOT_EVALUABLE,
    claims: {},
    elapsedSeconds: null,
    elapsedLower: null,
    elapsedUpper: null,
    maximumSeconds: gate.maximumSeconds,
    reasons: [],
    notes: [],
    receipt,
    application,
    profile: gate,
  };
  const set = (dimension: string, state: PromptnessState, basis: string, evidence: string[] = []): void => {
    answer.claims[dimension] = { state, basis, evidence };
  };
  const state = (dimension: string): PromptnessState | null => answer.claims[dimension]?.state ?? null;
  answer.notes.push(
    "promptness is evaluated beside the evidence, not inside it: it does not reorder events and it does not change the authorization answer",
  );
  for (const problem of gate.problems) answer.notes.push(`profile: ${problem}`);

  if (receipt === null || receipt.document === null) {
    set(
      "receipt_authenticity",
      NOT_ESTABLISHED,
      "no receipt record was supplied, so when the verifier accepted the revocation is unknown",
    );
    answer.reasons.push(REASON_NO_RECEIPT);
  } else if (!receipt.verified) {
    set("receipt_authenticity", NOT_ESTABLISHED, `the receipt is not usable: ${receipt.why}`, [
      ...receipt.problems,
    ]);
    answer.reasons.push(REASON_RECEIPT_UNRELIABLE);
  } else {
    set(
      "receipt_authenticity",
      ESTABLISHED,
      `the receipt verifies under the key of ${JSON.stringify(receipt.verifierId)} and names received_at ${String(receipt.receivedAt?.toISOString())}`,
      [`clock_domain=${String(receipt.clock?.domain_id)}`, `replica=${String(receipt.replicaId)}`],
    );
  }

  if (application === null || !application.supplied) {
    set(
      "application_authenticity",
      NOT_ESTABLISHED,
      "no application record was supplied, so whether the revocation was applied is unknown",
    );
    answer.reasons.push(REASON_NO_APPLICATION);
  } else if (!application.verified) {
    set("application_authenticity", NOT_ESTABLISHED, `the application record is not usable: ${application.why}`, [
      ...application.problems,
    ]);
    answer.reasons.push(REASON_APPLICATION_UNRELIABLE);
  } else if (application.times.length > 1) {
    set(
      "application_authenticity",
      NOT_ESTABLISHED,
      "several authentic application records name different applied_at times (" +
        application.times.map((moment) => moment.toISOString()).join(", ") +
        "), so when it happened is not established",
    );
    answer.reasons.push(REASON_DUPLICATE);
  } else {
    set(
      "application_authenticity",
      ESTABLISHED,
      `the application verifies under the key of ${JSON.stringify(application.verifierId)} and names applied_at ${String(application.appliedAt?.toISOString())}`,
      [
        `schema=${String(application.schema)}`,
        `clock_domain=${String((application.clock ?? {}).domain_id)}`,
      ],
    );
  }

  const receiptOk = state("receipt_authenticity") === ESTABLISHED;
  const applicationOk = state("application_authenticity") === ESTABLISHED;

  if (receiptOk && applicationOk && receipt !== null && application !== null) {
    const document = application.documents[0] ?? {};
    const appliedRevocation = obj(document.revocation);
    const named = receipt.revocation ?? {};
    if (application.received === null) {
      if (application.schema === applied.SCHEMA || application.schema === applied.SCHEMA_V2) {
        set(
          "event_binding",
          NOT_ESTABLISHED,
          `the application is ${JSON.stringify(application.schema)}, which predates the receipt binding, so it cannot say which receipt it acted on`,
        );
        answer.reasons.push(REASON_LEGACY_APPLICATION);
      } else {
        set("event_binding", NOT_ESTABLISHED, "the application carries no received block");
        answer.reasons.push(REASON_BINDING);
      }
    } else {
      const expected = receiptDigest(receipt.document as Record<string, unknown>);
      const problems: string[] = [];
      if (application.received.digest !== expected) {
        problems.push(
          `the application cites receipt ${JSON.stringify(application.received.digest ?? null)} and the receipt supplied digests to ${JSON.stringify(expected)}`,
        );
      }
      if (application.received.event_id !== receipt.eventId) {
        problems.push(
          `the application cites receipt event ${JSON.stringify(application.received.event_id ?? null)} and the receipt's event is ${JSON.stringify(receipt.eventId)}`,
        );
      }
      if (named.status_record_digest !== appliedRevocation.status_record_digest) {
        problems.push(
          `the receipt names withdrawal ${JSON.stringify(named.status_record_digest ?? null)} and the application names ${JSON.stringify(appliedRevocation.status_record_digest ?? null)}: a duration between two withdrawals is not a duration`,
        );
      }
      if (application.logicalVerifierId !== receipt.logicalVerifierId) {
        problems.push(
          `the application belongs to logical verifier ${JSON.stringify(application.logicalVerifierId)} and the receipt to ${JSON.stringify(receipt.logicalVerifierId)}`,
        );
      }
      if (problems.length > 0) {
        set("event_binding", CONTRADICTED, problems.join("; "));
        answer.reasons.push(REASON_BINDING);
      } else {
        set(
          "event_binding",
          ESTABLISHED,
          "the application cites this receipt by digest and event id, under one logical verifier",
        );
      }
    }
  }

  if (gate.committedOrder) {
    if (!receiptOk || !applicationOk || receipt === null || application === null) {
      set("event_order", NOT_ESTABLISHED, "the order of the two events cannot be asked until both records are authentic");
      answer.reasons.push(REASON_ORDER_MISSING);
    } else {
      const problems: string[] = [];
      if (options.receivedCommit == null) problems.push("no commit proof was supplied for the receipt event");
      if (options.appliedCommit == null) problems.push("no commit proof was supplied for the application event");
      if (problems.length > 0) {
        set("event_order", NOT_ESTABLISHED, problems.join("; "));
        answer.reasons.push(REASON_ORDER_MISSING);
      } else {
        const claim = orderClaim(
          options.receivedCommit as Record<string, unknown>,
          options.appliedCommit as Record<string, unknown>,
          options.membership ?? null,
          options.keys ?? {},
        );
        set("event_order", claim.state, claim.basis, claim.evidence);
        if (claim.reason !== null) answer.reasons.push(claim.reason);
      }
    }
  }

  if (receiptOk && applicationOk && receipt !== null && application !== null) {
    const claim = clockClaim(receipt, application);
    set("clock_comparability", claim.state, claim.basis, claim.evidence);
  } else {
    set(
      "clock_comparability",
      NOT_ESTABLISHED,
      "the two readings cannot be compared until both records are authentic",
    );
  }

  delayClaim(answer, receipt, application, gate, set, state);

  if (gate.maximumSeconds === null) {
    answer.result = BOUND_UNSET;
    if (!answer.reasons.includes(REASON_BOUND)) answer.reasons.push(REASON_BOUND);
  } else if (state("application_delay") === CONTRADICTED) {
    answer.result = EXCEEDED;
  } else if (DIMENSIONS.every((name) => state(name) === ESTABLISHED)) {
    answer.result = WITHIN;
  } else {
    answer.result = NOT_EVALUABLE;
  }
  return answer;
}

interface Claim4 {
  state: PromptnessState;
  basis: string;
  evidence: string[];
  reason: string | null;
}

function orderClaim(
  receivedCommit: Record<string, unknown>,
  appliedCommit: Record<string, unknown>,
  membership: ordering.Membership | null,
  keys: Record<string, Uint8Array>,
): Claim4 {
  const expected: Array<[string, Record<string, unknown>, string]> = [
    ["receipt", receivedCommit, ordering.KIND_REVOCATION_RECEIVED],
    ["application", appliedCommit, ordering.KIND_REVOCATION_APPLIED],
  ];
  for (const [name, commit, kind] of expected) {
    const found = obj(commit.entry).kind;
    if (found !== kind) {
      return {
        state: NOT_ESTABLISHED,
        basis: `the ${name} proof commits ${JSON.stringify(found ?? null)}, not ${JSON.stringify(kind)}`,
        evidence: [],
        reason: REASON_ORDER_INVALID,
      };
    }
  }
  if (membership === null) {
    return {
      state: NOT_ESTABLISHED,
      basis: "no verifier membership was supplied, so no committed position can be held to a replica set",
      evidence: [],
      reason: REASON_ORDER_MISSING,
    };
  }
  // `ordering.order` is the one place that knows what a position means: it
  // refuses a forked position, a history that does not chain, two logs and two
  // epochs. A duration is only computable once it answers `ordered_before`.
  const answer = ordering.order(receivedCommit, appliedCommit, membership, keys);
  if (answer.state === ordering.ORDER_BEFORE) {
    return { state: ESTABLISHED, basis: answer.basis, evidence: [...answer.evidence], reason: null };
  }
  if (answer.state === ordering.ORDER_AFTER) {
    return {
      state: CONTRADICTED,
      basis: `${answer.basis}: the revocation was applied before it was received`,
      evidence: [...answer.evidence],
      reason: REASON_ORDER,
    };
  }
  if (answer.state === ordering.ORDER_CONFLICTING) {
    return { state: CONTRADICTED, basis: answer.basis, evidence: [...answer.evidence], reason: REASON_ORDER };
  }
  let reason = REASON_ORDER_MISSING;
  if (answer.reason === ordering.REASON_CROSS_EPOCH) reason = REASON_ORDER_EPOCH;
  else if (answer.reason === ordering.REASON_INVALID || answer.reason === ordering.REASON_HISTORY) {
    reason = REASON_ORDER_INVALID;
  }
  return { state: NOT_ESTABLISHED, basis: answer.basis, evidence: [...answer.evidence], reason };
}

function clockClaim(receipt: Receipt, application: applied.OrderedApplication): Omit<Claim4, "reason"> {
  const receiptClock = receipt.clock ?? {};
  const appliedClock = application.clock ?? {};
  if (application.clock === null) {
    return {
      state: NOT_ESTABLISHED,
      basis: `the application is ${JSON.stringify(application.schema)}, which names no clock domain, so its reading cannot be compared with the receipt's`,
      evidence: [],
    };
  }
  const evidence = [
    `receipt_domain=${String(receiptClock.domain_id)}`,
    `application_domain=${String(appliedClock.domain_id)}`,
    `receipt_source=${String(receiptClock.source)}`,
    `application_source=${String(appliedClock.source)}`,
  ];
  if (receiptClock.domain_id !== appliedClock.domain_id) {
    return {
      state: NOT_ESTABLISHED,
      basis: `the receipt was read on ${JSON.stringify(receiptClock.domain_id ?? null)} and the application on ${JSON.stringify(appliedClock.domain_id ?? null)}: two clocks are not one duration, and this build does not assume they agree`,
      evidence,
    };
  }
  if (receiptClock.source !== appliedClock.source) {
    return {
      state: NOT_ESTABLISHED,
      basis: `the two readings name the same domain but different sources (${JSON.stringify(receiptClock.source ?? null)} and ${JSON.stringify(appliedClock.source ?? null)})`,
      evidence,
    };
  }
  const source = String(receiptClock.source);
  if (!(MONOTONIC_SOURCES as readonly string[]).includes(source) && source !== "timestamp-authority") {
    return { state: NOT_ESTABLISHED, basis: `clock source ${JSON.stringify(source)} is not usable for a duration`, evidence };
  }
  return {
    state: ESTABLISHED,
    basis: `both readings come from clock domain ${JSON.stringify(receiptClock.domain_id)} (${source})`,
    evidence,
  };
}

function delayClaim(
  answer: Promptness,
  receipt: Receipt | null,
  application: applied.OrderedApplication | null,
  profile: Profile,
  set: (dimension: string, state: PromptnessState, basis: string, evidence?: string[]) => void,
  state: (dimension: string) => PromptnessState | null,
): void {
  if (state("clock_comparability") !== ESTABLISHED) {
    set("application_delay", NOT_ESTABLISHED, "no interval exists until the two readings are known to come from one clock");
    return;
  }
  if (state("event_order") !== ESTABLISHED) {
    set(
      "application_delay",
      NOT_ESTABLISHED,
      "the events are not ordered, so the interval would be between two points of unknown order",
    );
    return;
  }
  if (receipt === null || application === null || receipt.receivedAt === null || application.appliedAt === null) {
    set("application_delay", NOT_ESTABLISHED, "one of the two readings is missing");
    return;
  }
  const receiptClock = receipt.clock ?? {};
  const appliedClock = application.clock ?? {};
  const delta = (application.appliedAt.getTime() - receipt.receivedAt.getTime()) / 1000;
  const receiptUncertainty = Math.max(asNumber(receiptClock.uncertainty_ms) / 1000, 0);
  const appliedUncertainty = Math.max(
    asNumber(appliedClock.uncertainty_ms) / 1000,
    asNumber(application.uncertaintySeconds),
  );
  const resolution = asNumber(receiptClock.resolution_ms) / 1000 + asNumber(appliedClock.resolution_ms) / 1000;
  const uncertainty = receiptUncertainty + appliedUncertainty + resolution;
  const round = (value: number): number => Math.round(value * 1e6) / 1e6;
  answer.elapsedSeconds = round(delta);
  answer.elapsedLower = round(delta - uncertainty);
  answer.elapsedUpper = round(delta + uncertainty);
  const evidence = [
    `received_at=${String(receipt.receivedAt.toISOString())}`,
    `applied_at=${String(application.appliedAt.toISOString())}`,
    `uncertainty_seconds=${round(uncertainty)}`,
  ];
  if (delta < -uncertainty) {
    set(
      "application_delay",
      CONTRADICTED,
      `the application is stamped ${Math.abs(delta).toFixed(6)}s before the receipt on one monotonic domain: a record was relabelled`,
      evidence,
    );
    answer.reasons.push(REASON_NEGATIVE);
    return;
  }
  if (profile.maximumSeconds === null) {
    set(
      "application_delay",
      NOT_ESTABLISHED,
      `the interval is ${delta.toFixed(6)}s (+/- ${uncertainty.toFixed(6)}s) and the profile defines no maximum application delay, so no bound was met or missed`,
      evidence,
    );
    return;
  }
  const bound = profile.maximumSeconds;
  evidence.push(`maximum_application_delay_seconds=${bound}`);
  if ((answer.elapsedUpper as number) <= bound) {
    set(
      "application_delay",
      ESTABLISHED,
      `the whole interval [${(answer.elapsedLower as number).toFixed(6)}s, ${(answer.elapsedUpper as number).toFixed(6)}s] is inside the ${bound}s bound`,
      evidence,
    );
    return;
  }
  if ((answer.elapsedLower as number) > bound) {
    set(
      "application_delay",
      CONTRADICTED,
      `the whole interval [${(answer.elapsedLower as number).toFixed(6)}s, ${(answer.elapsedUpper as number).toFixed(6)}s] is outside the ${bound}s bound: the verifier applied the revocation late`,
      evidence,
    );
    answer.reasons.push(REASON_EXCEEDED);
    return;
  }
  set(
    "application_delay",
    NOT_ESTABLISHED,
    `the interval [${(answer.elapsedLower as number).toFixed(6)}s, ${(answer.elapsedUpper as number).toFixed(6)}s] straddles the ${bound}s bound, so neither meeting it nor missing it is established`,
    evidence,
  );
  answer.reasons.push(REASON_UNCERTAIN);
}

export function report(answer: Promptness): Record<string, unknown> {
  const dimensions: Record<string, unknown> = {};
  for (const [name, claim] of Object.entries(answer.claims)) dimensions[name] = { ...claim };
  return {
    schema: REPORT,
    promptness: answer.result,
    maximum_application_delay_seconds: answer.maximumSeconds,
    elapsed_seconds: answer.elapsedSeconds,
    elapsed_lower_seconds: answer.elapsedLower,
    elapsed_upper_seconds: answer.elapsedUpper,
    rule_set: [...DIMENSIONS],
    dimensions,
    contradicted_dimensions: Object.entries(answer.claims)
      .filter(([, claim]) => claim.state === CONTRADICTED)
      .map(([name]) => name)
      .sort(),
    not_established_dimensions: Object.entries(answer.claims)
      .filter(([, claim]) => claim.state === NOT_ESTABLISHED)
      .map(([name]) => name)
      .sort(),
    reasons: [...answer.reasons],
    notes: [...answer.notes],
  };
}

// --- handing the answer to a receiver ---------------------------------------

/** The condition kind a receiver's policy reads for a promptness dimension. */
export const CONDITION_KIND = "promptness-dimension";

/** The state a dimension has to reach for the condition to be satisfied. */
export const CONDITION_TARGET: Record<string, string> = {
  [ESTABLISHED]: ESTABLISHED,
  [NOT_ESTABLISHED]: ESTABLISHED,
  [CONTRADICTED]: CONTRADICTED,
};

/**
 * The conditions a receiver would need met before re-deciding, one per dimension.
 *
 * A contradicted dimension is stated as what it is: the condition is that it
 * stays contradicted, because waiting does not un-contradict evidence.
 */
export function conditions(answer: Promptness): Array<Record<string, unknown>> {
  const out: Array<Record<string, unknown>> = [];
  for (const name of DIMENSIONS) {
    const state = answer.claims[name]?.state;
    if (state === undefined || state === ESTABLISHED) continue;
    out.push({
      kind: CONDITION_KIND,
      dimension: name,
      state: CONDITION_TARGET[state] ?? ESTABLISHED,
      observed: state,
      basis: answer.claims[name]?.basis ?? "",
    });
  }
  return out;
}

/** A HOLD block a receiver may adopt as its own policy, or refuse. */
export function holdSuggestion(
  answer: Promptness,
  owner: string,
  deadlineSeconds: number,
): Record<string, unknown> {
  const unmet = DIMENSIONS.filter((name) => {
    const state = answer.claims[name]?.state;
    return state !== undefined && state !== ESTABLISHED;
  });
  const contradicted = Object.entries(answer.claims)
    .filter(([, claim]) => claim.state === CONTRADICTED)
    .map(([name]) => name);
  let condition: string;
  if (unmet.length === 0) condition = "the promptness profile is met; re-decide on the evidence alone";
  else if (contradicted.length > 0) {
    condition = `promptness ${contradicted.join(", ")} is contradicted; hold pending an owner finding`;
  } else {
    condition = `promptness ${unmet.join(", ")} must be established under the receiver's profile`;
  }
  const hold: Record<string, unknown> = { owner, condition, deadline_seconds: deadlineSeconds };
  if (unmet.length > 0) {
    const first = unmet[0] as string;
    hold.condition_check = {
      kind: CONDITION_KIND,
      dimension: first,
      state: CONDITION_TARGET[answer.claims[first]?.state ?? ESTABLISHED] ?? ESTABLISHED,
    };
  }
  return hold;
}
