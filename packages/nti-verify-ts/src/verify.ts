/**
 * Receipt verification in TypeScript: the same rule sets the Python verifier
 * applies, so a Node, Forge or Agentforce runtime can check a receipt without
 * shelling out to Python.
 *
 * Two layers are reported separately, because they fail for different reasons:
 * integrity is about the bytes (root, signature, key identifier), authority is
 * about the claim (was the status read fresh, from a named source, and does
 * "zero arrivals" actually mean non-arrival). Revision 3 adds the anchor and
 * clearing layers on top of both.
 *
 * The verdict is never derived from field names. Dispatch is on `profile`, and a
 * receipt that does not declare one is read as a base `nti.receipt.pq/4`
 * receipt. Anything unrecognised is INCONCLUSIVE: this verifier does not fall
 * back to a rule set the sender did not name.
 */

import { canonicalBytes, canonicalText } from "./canonical.ts";
import { checkAgainstReceipt, loadStatusResponse, statusDigest } from "./status-evidence.ts";
import { attachCommit, bindDecision, loadApplication } from "./revocation-applied.ts";
import { loadMembership } from "./ordering.ts";
import { DuplicateKeyError, JsonNumber, JsonSyntaxError, isIntegerValue, num, parseStrict, type JsonValue } from "./json-strict.ts";
import { bytesToHex, hexToBytes, merkleRoot, sha256Hex, verifyInclusion } from "./merkle.ts";
import {
  DIMENSIONS,
  DIMENSIONS_V7,
  evaluate as evaluateAuthorization,
  loadKeyring,
  loadSnapshot,
  rootFor,
  comparisonStatus,
  type Report as AuthorizationReport,
} from "./authorization.ts";
import { PQ_ALGORITHMS, algorithmFor, hexToBytesStrict, signatureVerifies } from "./pqc.ts";

export const VERSION = "0.1.0";

export const PASS = "PASS";
export const FAIL = "FAIL";
export const INCONCLUSIVE = "INCONCLUSIVE";
// A layer that never ran has not passed. Reporting PASS would say the question
// was answered; reporting FAIL would invent a finding. It gets its own word at
// the layer, ranked above PASS and below INCONCLUSIVE (see LAYER_SEVERITY). It
// is never an overall verdict: an applicable layer that was not evaluated makes
// the evidence INCONCLUSIVE with the reason NOT_EVALUABLE.
export const NOT_EVALUATED = "NOT EVALUATED";
// A receipt that poses no question to a layer has not passed it either. A base
// /4 receipt with no observation block asks nothing about authority, and "PASS"
// there reads as an answer. Ranked with PASS: it neither raises nor lowers the
// overall verdict.
export const NOT_APPLICABLE = "NOT APPLICABLE";
// Why an overall INCONCLUSIVE came out that way: the evidence needed is absent
// or unbound (NOT_EVALUABLE), or it was read and does not describe the instant
// asked about (STALE).
export const NOT_EVALUABLE = "NOT_EVALUABLE";
export const STALE = "STALE";
export const REASON_CODES = [NOT_EVALUABLE, STALE];
// Where the authority layer's answer came from. The verdict says whether the
// answer held; this says what a receiver is entitled to conclude from it. A PASS
// resting on `issuer_account` is the issuer's account of the status, bound into
// the root so it cannot be edited, but not the status source's own word.
export const EVIDENCE_STATUS_SOURCE = "status_source";
export const EVIDENCE_ISSUER_ACCOUNT = "issuer_account";
export const EVIDENCE_UNVERIFIED_SOURCE = "unverified_status_source";
export const EVIDENCE_ABSENT = "absent";
export const AUTHORITY_EVIDENCE = [
  EVIDENCE_STATUS_SOURCE,
  EVIDENCE_ISSUER_ACCOUNT,
  EVIDENCE_UNVERIFIED_SOURCE,
  EVIDENCE_ABSENT,
];

export const EXIT_VERIFIED = 0;
export const EXIT_REJECTED = 1;
export const EXIT_INCONCLUSIVE = 2;
export const EXIT_USAGE = 64;
export const EXIT_MALFORMED = 65;

export const PROFILE_WIMSE_V1 = "nti.wimse.interop/1";
export const PROFILE_WIMSE_V2 = "nti.wimse.interop/2";
export const PROFILE_WIMSE_V3 = "nti.wimse.interop/3";
export const PROFILE_WIMSE = PROFILE_WIMSE_V3;
export const V4 = "nti.receipt.pq/4";
export const V5 = "nti.receipt.pq/5";
export const V6 = "nti.receipt.pq/6";
export const V7 = "nti.receipt.pq/7";
export const V3_SCHEMAS = ["nti.receipt.pq/2", "nti.receipt.pq/3"];
/** A classical profile, so an Ed25519 producer is not relabelled as post-quantum. */
export const ED25519_V1 = "nti.receipt.ed25519/1";

/**
 * Which signature algorithms each rule set admits.
 *
 * A `.pq` schema signed with a classical algorithm is not a weaker pass: it is a
 * receipt that breaks the rules of the profile it names, which is a definite
 * finding. The Python verifier holds the same table, and the parity test holds
 * the two to the same answers.
 */
export const PROFILE_ALGORITHMS: Record<string, readonly string[]> = {
  [V4]: PQ_ALGORITHMS,
  [V5]: PQ_ALGORITHMS,
  [V6]: PQ_ALGORITHMS,
  [ED25519_V1]: ["Ed25519"],
  [PROFILE_WIMSE_V1]: PQ_ALGORITHMS,
  [PROFILE_WIMSE_V2]: PQ_ALGORITHMS,
  [PROFILE_WIMSE_V3]: PQ_ALGORITHMS,
  "nti.receipt.pq/2": PQ_ALGORITHMS,
  "nti.receipt.pq/3": PQ_ALGORITHMS,
};

/**
 * Check the algorithm against the rule set, recording the verdict it deserves.
 * Returns false when the caller should stop: either the tool cannot check the
 * algorithm, or the rule set does not admit it.
 */
function admitAlgorithm(algorithm: string | undefined, receipt: Obj, checks: Checks): boolean {
  if (algorithmFor(algorithm) === undefined) {
    checks.integrity.undecidable.push(`algorithm ${JSON.stringify(algorithm)} is not one this tool can check`);
    return false;
  }
  const ruleSet = text(receipt.profile) ?? text(receipt.schema) ?? "";
  const admitted = PROFILE_ALGORITHMS[ruleSet];
  if (admitted !== undefined && !admitted.includes(algorithm!)) {
    const classical = algorithmFor(algorithm!)!.quantumSafe === false;
    checks.integrity.failures.push(
      `algorithm ${algorithm} is not admitted by ${ruleSet}: that rule set admits ${admitted.join(", ")}` +
        (classical && !ruleSet.startsWith("nti.receipt.ed25519")
          ? ". A classical signature over a document that names a post-quantum rule set is a different claim, not a weaker pass"
          : ""),
    );
    return false;
  }
  return true;
}

export const STATUS_MAX_AGE_SECONDS = 300;
export const MODE_LOCAL = "local";
export const MODE_HIGH_ASSURANCE = "high-assurance";
export const ANCHOR_MODES = [MODE_LOCAL, MODE_HIGH_ASSURANCE];

const V4_ACTION_KEYS = ["actor", "capability_id", "capability_token_ref", "payload_hash", "signer_id"];
const V4_STATUS_KEYS = ["reported_mode", "reason_code", "source_id", "response_digest", "revoked_at", "recorded_at"];

const WIMSE_V1_TOP_LEVEL = ["receipt_id", "issued_at", "action", "decision", "merkle_root", "signer_id", "receiver_observation"];
const WIMSE_V1_OBSERVATION = [
  "attempt_id",
  "log_id",
  "source_id",
  "response_digest",
  "recorded_at",
  "observed_through",
  "revoked_at",
  "arrivals",
  "submission_sealed",
];
const WIMSE_V2_TOP_LEVEL = [...WIMSE_V1_TOP_LEVEL, "signing_key_id"];
const WIMSE_V2_INTEGRITY_OBSERVATION = ["arrivals", "submission_sealed"];
const WIMSE_V2_AUTHORITY_OBSERVATION = [...WIMSE_V1_OBSERVATION, "source_version"];
const WIMSE_V2_PROVENANCE = ["source_id", "source_version", "response_digest", "recorded_at"];
const WIMSE_V2_ACTION = ["actor", "capability_id", "capability_token_ref", "payload_hash"];
const WIMSE_V3_TOP_LEVEL = [...WIMSE_V2_TOP_LEVEL, "anchor"];

const ANCHOR_KEYS = ["log_id", "policy_id", "tree_size", "tree_head", "leaf", "leaf_index", "inclusion_path", "beacon_round", "checkpoint_signature"];
const LEAF_KEYS = ["attempt_id", "jti", "receipt_id", "global_sequence"];
const CHECKPOINT_SIGNATURE_KEYS = ["alg", "key_id", "value"];

export type Obj = { [key: string]: JsonValue };

export function isObject(value: JsonValue | undefined): value is Obj {
  return typeof value === "object" && value !== null && !Array.isArray(value) && !(value instanceof JsonNumber);
}

function text(value: JsonValue | undefined): string | undefined {
  return typeof value === "string" ? value : undefined;
}

function present(value: JsonValue | undefined): boolean {
  if (value === undefined || value === null) return false;
  if (typeof value === "string") return value.length > 0;
  if (value instanceof JsonNumber) return true;
  if (Array.isArray(value)) return value.length > 0;
  if (typeof value === "boolean") return true;
  return Object.keys(value as Obj).length > 0;
}

function timestamp(value: JsonValue | undefined): number | undefined {
  if (typeof value !== "string") return undefined;
  if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$/.test(value)) return undefined;
  const milliseconds = Date.parse(value);
  return Number.isNaN(milliseconds) ? undefined : milliseconds;
}

export class Layer {
  failures: string[] = [];
  undecidable: string[] = [];
  notes: string[] = [];
}

export class Checks {
  integrity = new Layer();
  authority = new Layer();
  // Whether the authority questions were put. False when an earlier rule
  // refused the receipt or could not read it.
  authorityEvaluated = false;
  // Whether the receipt poses the status questions at all: an observation block,
  // or a status response the receiver supplied. A receipt that poses none leaves
  // this layer with nothing to answer, which is not the same as not answering.
  authorityApplicable = false;
  // What the authority answer rests on: `status_source` when a supplied response
  // verified and bound, `issuer_account` when it came from the receipt's own
  // root-bound fields, `absent` when a response was required and none arrived,
  // `unverified_status_source` when one arrived and could not be tied to the
  // receipt. null when the layer was not applicable or never reached.
  authorityEvidence: string | null = null;
  anchor: Layer | null = null;
  clearing: Layer | null = null;
  notes: string[] = [];
  // The undecidable findings that say "this answer does not describe the instant
  // asked about" rather than "this answer is missing something". They turn a
  // freshness gap into STALE instead of the generic NOT_EVALUABLE.
  staleFindings: string[] = [];
  authorization: AuthorizationReport | null = null;
  requireAuthorizedExecution = false;

  get integrityVerdict(): string {
    return verdictOf(this.integrity.failures, this.integrity.undecidable);
  }
  get authorityVerdict(): string {
    // A definite contradiction outranks everything below it: the receipt says
    // two incompatible things, and that stands whether or not the rest of the
    // layer could be reached. With no contradiction, an unreached layer has no
    // answer -- not a favourable one.
    if (this.authority.failures.length > 0) return FAIL;
    // A layer nobody asked about has no answer to give; "PASS" made an unasked
    // question look answered.
    if (!this.authorityApplicable) return NOT_APPLICABLE;
    if (!this.authorityEvaluated) return NOT_EVALUATED;
    return this.authority.undecidable.length > 0 ? INCONCLUSIVE : PASS;
  }
  get anchorVerdict(): string | null {
    return this.anchor === null ? null : verdictOf(this.anchor.failures, this.anchor.undecidable);
  }
  get clearingVerdict(): string | null {
    return this.clearing === null ? null : verdictOf(this.clearing.failures, this.clearing.undecidable);
  }
  // The overall evidence verdict: PASS, FAIL or INCONCLUSIVE. Layer states
  // collapse through OVERALL_FROM_LAYER, so a layer that was never reached makes
  // the evidence INCONCLUSIVE rather than minting a fourth overall word.
  get finalVerdict(): string {
    return overall(this.integrityVerdict, this.authorityVerdict, this.anchorVerdict, this.clearingVerdict);
  }
  // Why the verdict came out as it did. Only the two receipt layers contribute:
  // the anchor and clearing layers carry their own documented vocabulary.
  get reasonCodes(): string[] {
    const codes: string[] = [];
    if (this.integrityVerdict === INCONCLUSIVE) codes.push(NOT_EVALUABLE);
    const authority = this.authorityVerdict;
    if (this.authorityApplicable && (authority === NOT_EVALUATED || authority === INCONCLUSIVE)) {
      const undecided = this.authority.undecidable.filter((finding) => !this.staleFindings.includes(finding));
      if (authority === NOT_EVALUATED || undecided.length > 0) codes.push(NOT_EVALUABLE);
      if (this.staleFindings.length > 0) codes.push(STALE);
    }
    return [...new Set(codes)];
  }
  get failures(): string[] {
    return [
      ...this.integrity.failures,
      ...this.authority.failures,
      ...(this.anchor?.failures ?? []),
      ...(this.clearing?.failures ?? []),
    ];
  }
  get undecidable(): string[] {
    return [
      ...this.integrity.undecidable,
      ...this.authority.undecidable,
      ...(this.anchor?.undecidable ?? []),
      ...(this.clearing?.undecidable ?? []),
    ];
  }
}

// A layer that never ran outranks PASS when the question is what the receipt as a
// whole establishes: an unasked question cannot be outvoted into a clean answer.
const LAYER_SEVERITY: Record<string, number> = {
  [PASS]: 0,
  [NOT_APPLICABLE]: 0,
  [NOT_EVALUATED]: 1,
  [INCONCLUSIVE]: 2,
  [FAIL]: 3,
};
// Layer states collapse into the three overall verdicts here, in one place. NOT
// APPLICABLE collapses to PASS: a layer nobody asked about changes nothing.
const OVERALL_FROM_LAYER: Record<string, string> = {
  [PASS]: PASS,
  [NOT_APPLICABLE]: PASS,
  [NOT_EVALUATED]: INCONCLUSIVE,
  [INCONCLUSIVE]: INCONCLUSIVE,
  [FAIL]: FAIL,
};
const SEVERITY: Record<string, number> = { [PASS]: 0, [INCONCLUSIVE]: 1, [FAIL]: 2 };

export function verdictOf(failures: string[], undecidable: string[]): string {
  // A definite failure outranks an unknown: "I know it is wrong" beats "I could
  // not tell", and the reader needs the stronger answer.
  if (failures.length > 0) return FAIL;
  if (undecidable.length > 0) return INCONCLUSIVE;
  return PASS;
}

export function combine(...verdicts: string[]): string {
  let worst = PASS;
  for (const value of verdicts) {
    if ((LAYER_SEVERITY[value] ?? 0) > LAYER_SEVERITY[worst]!) worst = value;
  }
  return worst;
}

export function overall(...layers: Array<string | null>): string {
  const states = layers.filter((state): state is string => state !== null && state !== undefined);
  if (states.length === 0) return INCONCLUSIVE;
  let worst = PASS;
  for (const state of states) {
    const mapped = OVERALL_FROM_LAYER[state] ?? INCONCLUSIVE;
    if (SEVERITY[mapped]! > SEVERITY[worst]!) worst = mapped;
  }
  return worst;
}

export function exitFor(verdict: string): number {
  if (verdict === PASS) return EXIT_VERIFIED;
  if (verdict === FAIL) return EXIT_REJECTED;
  return EXIT_INCONCLUSIVE;
}

export function keyId(publicKey: Uint8Array): string {
  return "sha256:" + sha256Hex(publicKey);
}

function bodyOf(receipt: Obj): Uint8Array {
  const body: Obj = {};
  for (const [key, value] of Object.entries(receipt)) {
    if (key !== "signature") body[key] = value;
  }
  return canonicalBytes(body);
}

function digestOf(value: JsonValue): string {
  return sha256Hex(canonicalBytes(value));
}

function signatureBlock(receipt: Obj): { algorithm?: string; value?: string } {
  const block = receipt.signature;
  if (!isObject(block)) return {};
  return { algorithm: text(block.alg), value: text(block.value) };
}

export function v4Leaves(receipt: Obj): string[] {
  return [
    digestOf(receipt.action!),
    digestOf({ decision: receipt.decision! }),
    digestOf(receipt.observed_status!),
    digestOf({ receipt_id: receipt.receipt_id!, issued_at: receipt.issued_at! }),
  ];
}

export function wimseLeaves(receipt: Obj, profile: string): string[] {
  const leaves = [
    digestOf(receipt.action!),
    digestOf({ decision: receipt.decision! }),
    digestOf(receipt.receiver_observation!),
    digestOf({ receipt_id: receipt.receipt_id!, issued_at: receipt.issued_at! }),
  ];
  if (profile === PROFILE_WIMSE_V2 || profile === PROFILE_WIMSE_V3) {
    leaves.push(digestOf({ signing_key_id: receipt.signing_key_id! }));
  }
  if (profile === PROFILE_WIMSE_V3) {
    leaves.push(digestOf({ anchor: receipt.anchor! }));
  }
  return leaves;
}

function freshness(recordedAt: JsonValue | undefined, issuedAt: JsonValue | undefined, maxAge: number) {
  const failures: string[] = [];
  const undecidable: string[] = [];
  // `stale` names the subset that is a freshness finding, so the caller can say
  // the answer went STALE rather than that it could not be evaluated at all. A
  // timestamp that cannot be read placed nothing on the timeline to be stale.
  const stale: string[] = [];
  if (maxAge <= 0) return { failures, undecidable, stale };
  const recorded = timestamp(recordedAt);
  const issued = timestamp(issuedAt);
  if (recorded === undefined || issued === undefined) {
    undecidable.push("recorded_at or issued_at is not an RFC 3339 timestamp, so status age is unknown");
    return { failures, undecidable, stale };
  }
  const age = (issued - recorded) / 1000;
  if (age < 0) {
    const finding =
      `status was recorded ${Math.abs(Math.trunc(age))}s after the receipt was issued: the ordering is ` +
      "impossible, so either a clock or the record is wrong and neither can be told apart";
    undecidable.push(finding);
    stale.push(finding);
    return { failures, undecidable, stale };
  }
  if (age > maxAge) {
    const finding =
      `status was recorded ${Math.trunc(age)}s before issue, beyond the ${maxAge}s freshness window: ` +
      "the answer may have changed since it was read";
    undecidable.push(finding);
    stale.push(finding);
  }
  return { failures, undecidable, stale };
}

function outOfScope(declared: string | undefined, receipt: Obj, requested: string | undefined): string {
  const target = requested ?? PROFILE_WIMSE;
  if (declared === PROFILE_WIMSE_V1 || declared === PROFILE_WIMSE_V2 || declared === PROFILE_WIMSE_V3) {
    return (
      `receipt declares ${declared}, you asked for ${target}. The two revisions use different ` +
      "Merkle recipes, so a receipt is only checked under the revision it names"
    );
  }
  if (declared === undefined && "observed_status" in receipt) {
    return (
      "base nti.receipt.pq/4 receipt: no profile discriminator, carries observed_status. " +
      `Out of scope for profile ${target}; adjudicate it under the observed_status rules.`
    );
  }
  if (declared === undefined) {
    return (
      "no profile discriminator: the receipt does not say which rule set applies, " +
      "and this verifier does not guess from field names"
    );
  }
  return `unrecognised profile ${declared}: refusing to fall back to base rules`;
}

function arrivalVerdict(
  checks: Checks,
  decision: JsonValue | undefined,
  arrivals: number,
  sealed: boolean,
  observedThrough: JsonValue | undefined,
): void {
  // The two decisions ask opposite questions of the same number. A Deny that was
  // honoured is a sealed window with no arrival in it; an arrival after a Deny is
  // the violation. An Allow expects an arrival, so a sealed window with none
  // shows the permitted action never happened.
  if (decision === "Deny") {
    if (arrivals > 0) {
      checks.authority.failures.push(
        `${arrivals} arrival(s) after a Deny: the submission was refused and evidence of it arriving ` +
          "anyway contradicts the halt",
      );
      return;
    }
    if (sealed) return;
    checks.authority.undecidable.push(
      "zero arrivals after a Deny but the submission is not sealed: the observation covers only up to " +
        `${canonicalText(observedThrough ?? null)}, so a later arrival cannot be ruled out`,
    );
    return;
  }
  if (arrivals > 0) return;
  if (sealed) {
    checks.authority.failures.push(
      "decision Allow with zero arrivals over a sealed submission: the action was permitted and the " +
        "closed window records that it never arrived",
    );
    return;
  }
  checks.authority.undecidable.push(
    "zero arrivals with the submission not sealed: the observation covers only up to " +
      `${canonicalText(observedThrough ?? null)}, so the absence of an arrival is not established`,
  );
}

function checkWimseV1(receipt: Obj, publicKey: Uint8Array, checks: Checks, options: Options = {}): void {
  checks.notes.push(
    `${PROFILE_WIMSE_V1} predates the status-provenance requirement: it carries no ` +
      `source_version and no signing_key_id. ${PROFILE_WIMSE_V2} requires both`,
  );
  const { algorithm, value } = signatureBlock(receipt);
  if (!admitAlgorithm(algorithm, receipt, checks)) {
    // A refused algorithm is not a missing receipt. The authorization
    // questions still have an answer -- "not checked" -- and the receipt
    // gets it, the same way checkBase gives one to a /4 receipt.
    finishAuthorization(receipt, checks, options, null);
    return;
  }
  const missing = WIMSE_V1_TOP_LEVEL.filter((key) => !(key in receipt));
  if (missing.length > 0) {
    checks.integrity.undecidable.push(`receipt is missing ${missing.join(", ")}`);
    return;
  }
  const observation = receipt.receiver_observation;
  if (!isObject(observation)) {
    checks.integrity.undecidable.push("receiver_observation is not an object");
    return;
  }
  const absent = WIMSE_V1_OBSERVATION.filter((key) => !(key in observation));
  if (absent.length > 0) {
    checks.integrity.undecidable.push(`receiver_observation is missing ${absent.join(", ")}`);
    return;
  }
  const arrivals = observation.arrivals;
  if (!isIntegerValue(arrivals) || num(arrivals)! < 0) {
    checks.integrity.undecidable.push(`arrivals is ${canonicalText(arrivals ?? null)}, expected a non-negative integer`);
    return;
  }
  if (typeof observation.submission_sealed !== "boolean") {
    checks.integrity.undecidable.push(`submission_sealed is ${canonicalText(observation.submission_sealed ?? null)}, expected a boolean`);
    return;
  }
  if (receipt.decision !== "Allow" && receipt.decision !== "Deny") {
    checks.integrity.undecidable.push(`decision is ${canonicalText(receipt.decision ?? null)}, expected Allow or Deny`);
    return;
  }
  if (!isObject(receipt.action)) {
    checks.integrity.undecidable.push("action is not an object");
    return;
  }
  const expected = merkleRoot(wimseLeaves(receipt, PROFILE_WIMSE_V1));
  if (receipt.merkle_root !== expected) {
    checks.integrity.failures.push(`merkle root is ${canonicalText(receipt.merkle_root ?? null)}, recomputed ${expected}`);
  }
  if (!signatureVerifies(algorithm!, publicKey, value, bodyOf(receipt))) {
    checks.integrity.failures.push(`${algorithm} signature does not verify over the receipt body`);
  }
  if (checks.integrity.failures.length > 0) return;
  checks.authorityEvaluated = true;
  arrivalVerdict(checks, receipt.decision, num(arrivals)!, observation.submission_sealed as boolean, observation.observed_through);
  finishAuthorization(receipt, checks, options, PASS);
}

function checkWimseV2Plus(
  receipt: Obj,
  publicKey: Uint8Array,
  maxAge: number,
  profile: string,
  checks: Checks,
  options: Options = {},
): void {
  const { algorithm, value } = signatureBlock(receipt);
  if (!admitAlgorithm(algorithm, receipt, checks)) {
    // A refused algorithm is not a missing receipt. The authorization
    // questions still have an answer -- "not checked" -- and the receipt
    // gets it, the same way checkBase gives one to a /4 receipt.
    finishAuthorization(receipt, checks, options, null);
    return;
  }
  const topLevel = profile === PROFILE_WIMSE_V3 ? WIMSE_V3_TOP_LEVEL : WIMSE_V2_TOP_LEVEL;
  const missing = topLevel.filter((key) => !(key in receipt));
  if (missing.length > 0) {
    checks.integrity.undecidable.push(`receipt is missing ${missing.join(", ")}`);
    return;
  }
  const observation = receipt.receiver_observation;
  if (!isObject(observation)) {
    checks.integrity.undecidable.push("receiver_observation is not an object");
    return;
  }
  const absentIntegrity = WIMSE_V2_INTEGRITY_OBSERVATION.filter((key) => !(key in observation));
  if (absentIntegrity.length > 0) {
    checks.integrity.undecidable.push(
      `receiver_observation is missing ${absentIntegrity.join(", ")}: the arrival claim cannot be read`,
    );
    return;
  }
  if (!isObject(receipt.action)) {
    checks.integrity.undecidable.push("action is not an object");
    return;
  }
  const arrivals = observation.arrivals;
  if (!isIntegerValue(arrivals) || num(arrivals)! < 0) {
    checks.integrity.undecidable.push(`arrivals is ${canonicalText(arrivals ?? null)}, expected a non-negative integer`);
    return;
  }
  if (typeof observation.submission_sealed !== "boolean") {
    checks.integrity.undecidable.push(`submission_sealed is ${canonicalText(observation.submission_sealed ?? null)}, expected a boolean`);
    return;
  }
  if (receipt.decision !== "Allow" && receipt.decision !== "Deny") {
    checks.integrity.undecidable.push(`decision is ${canonicalText(receipt.decision ?? null)}, expected Allow or Deny`);
    return;
  }

  const expected = merkleRoot(wimseLeaves(receipt, profile));
  if (receipt.merkle_root !== expected) {
    checks.integrity.failures.push(`merkle root is ${canonicalText(receipt.merkle_root ?? null)}, recomputed ${expected}`);
  }
  if (!signatureVerifies(algorithm!, publicKey, value, bodyOf(receipt))) {
    checks.integrity.failures.push(`${algorithm} signature does not verify over the receipt body`);
  }
  const declaredKey = receipt.signing_key_id;
  const actualKey = keyId(publicKey);
  if (declaredKey !== actualKey) {
    checks.integrity.failures.push(`signing_key_id is ${canonicalText(declaredKey ?? null)}, but the key supplied is ${actualKey}`);
  }
  if (checks.integrity.failures.length > 0) {
    finishAuthorization(receipt, checks, options, FAIL);
    return;
  }

  checks.authorityEvaluated = true;
  const absentAuthority = WIMSE_V2_AUTHORITY_OBSERVATION.filter((key) => !(key in observation));
  if (absentAuthority.length > 0) {
    checks.authority.undecidable.push(
      `receiver_observation is missing ${absentAuthority.join(", ")}: status cannot be adjudicated`,
    );
  } else {
    const empty = WIMSE_V2_PROVENANCE.filter((key) => !present(observation[key]));
    if (empty.length > 0) {
      checks.authority.undecidable.push(
        `status provenance is empty: ${empty.join(", ")}. A status answer with no digest, ` +
          "source, version or read time cannot be checked against anything",
      );
    }
  }

  const absentAction = WIMSE_V2_ACTION.filter((key) => !present((receipt.action as Obj)[key]));
  if (absentAction.length > 0) {
    checks.authority.undecidable.push(
      `action is missing ${absentAction.join(", ")}: the grant this decision rests on is not named`,
    );
  }

  const age = freshness(observation.recorded_at, receipt.issued_at, maxAge);
  checks.authority.failures.push(...age.failures);
  checks.authority.undecidable.push(...age.undecidable);
  checks.staleFindings.push(...age.stale);

  arrivalVerdict(checks, receipt.decision, num(arrivals)!, observation.submission_sealed as boolean, observation.observed_through);
  finishAuthorization(receipt, checks, options, PASS);
}

interface Options {
  profile?: string;
  maxStatusAgeSeconds?: number;
  mode?: string;
  trustStore?: Obj;
  state?: Obj;
  /** The signers this receiver accepts, by key id (`nti.keyring/1`). */
  keyring?: unknown;
  /** The policy this receiver applies to a /7 receipt (`nti.policy/1`). */
  policyDocument?: Obj;
  /** The receiver's admission requirements (`nti.admission/1`). */
  admission?: Obj;
  /** A status source's own signed answer (`nti.status-response/1`). */
  statusResponse?: unknown;
  /** The status source's key, when it is not resolved through the keyring. */
  statusKey?: Uint8Array | null;
  /** The only status source this receiver accepts an answer from. */
  statusSource?: string | null;
  /** The source versions this receiver accepts. */
  acceptedStatusVersions?: string[] | null;
  /** Refuse to answer the authority question from the issuer's own status fields. */
  requireStatusResponse?: boolean;
  /** A signed statement about the grant's window and revocation. */
  snapshotDocument?: unknown;
  /** More than one statement about the same grant; each is loaded and verified. */
  snapshotDocuments?: unknown[];
  /** This verifier's own signed record(s) of when it applied a revocation. */
  revocationApplications?: unknown[] | null;
  /** Public key of the verifier that signed `revocationApplications`. */
  revocationApplicationKey?: Uint8Array | null;
  /** The only verifier whose application record this receiver accepts as its own. */
  revocationVerifierId?: string | null;
  /** nti.verifier.commit/1 proving where the logical verifier committed the application. */
  revocationCommit?: unknown;
  /** nti.verifier.commit/1 proving where the logical verifier committed this decision. */
  decisionCommit?: unknown;
  /** nti.verifier.membership/1: the replica set this receiver is willing to believe. */
  verifierMembership?: unknown;
  /** nti.verifier.checkpoint/1 to anchor the commits against. */
  verifierCheckpoint?: unknown;
  /** Require a committed position for both events. */
  requireVerifierOrdering?: boolean;
  /** Provenance labels for `snapshotDocument`/`snapshotDocuments`, in the same order. */
  snapshotSources?: (string | null)[];
  policy?: string;
  evaluateAt?: string;
  signerKeyId?: string;
  expectedPayloadHash?: string;
  maxDepth?: number;
  requireAuthorizedExecution?: boolean;
  authorityPublication?: unknown;
  authorityPublicationKey?: Uint8Array;
  authorityPublicationLogId?: string;
  authorityPublicationError?: string;
  requireAppendOnlyRevocation?: boolean;
}

function acceptedStatusSource(trustStore: Obj | undefined, sourceId: JsonValue | undefined): Obj | undefined {
  if (!trustStore) return undefined;
  const anchors = trustStore.status_anchors;
  if (!Array.isArray(anchors)) return undefined;
  for (const entry of anchors) {
    if (isObject(entry) && entry.source_id === sourceId) return entry;
  }
  return undefined;
}

function acceptedLog(trustStore: Obj | undefined, logId: JsonValue | undefined): Obj | undefined {
  if (!trustStore) return undefined;
  const entries = trustStore.accepted;
  if (!Array.isArray(entries)) return undefined;
  for (const entry of entries) {
    if (isObject(entry) && entry.log_id === logId) return entry;
  }
  return undefined;
}

function checkpointStatement(anchor: Obj): Uint8Array {
  return canonicalBytes({
    log_id: anchor.log_id ?? null,
    tree_size: anchor.tree_size ?? null,
    tree_head: anchor.tree_head ?? null,
    beacon_round: anchor.beacon_round ?? null,
  });
}

function checkAnchor(
  receipt: Obj,
  anchor: JsonValue | undefined,
  trustStore: Obj | undefined,
  state: Obj | undefined,
  mode: string,
): Layer {
  const layer = new Layer();
  if (anchor === undefined || anchor === null) {
    if (mode === MODE_HIGH_ASSURANCE) {
      layer.undecidable.push(
        "no anchor: the receipt is self-asserted, and this mode requires a checkpoint from an accepted neutral log",
      );
    } else {
      layer.notes.push("no anchor: local mode allows an offline receipt, so no non-equivocation claim is made");
    }
    return layer;
  }
  if (!isObject(anchor)) {
    layer.undecidable.push("anchor is not an object");
    return layer;
  }
  const absent = ANCHOR_KEYS.filter((key) => !(key in anchor));
  if (absent.length > 0) {
    layer.undecidable.push(`anchor is missing ${absent.join(", ")}: no inclusion or checkpoint claim can be checked`);
    return layer;
  }
  const leaf = anchor.leaf;
  if (!isObject(leaf)) {
    layer.undecidable.push("anchor.leaf is not an object");
    return layer;
  }
  const absentLeaf = LEAF_KEYS.filter((key) => !(key in leaf));
  if (absentLeaf.length > 0) {
    layer.undecidable.push(`anchor.leaf is missing ${absentLeaf.join(", ")}`);
    return layer;
  }
  if (!isIntegerValue(anchor.tree_size) || !isIntegerValue(anchor.leaf_index)) {
    layer.undecidable.push("tree_size or leaf_index is not an integer");
    return layer;
  }
  if (!Array.isArray(anchor.inclusion_path)) {
    layer.undecidable.push("inclusion_path is not a list");
    return layer;
  }
  const leafHex = digestOf(leaf);
  const path = anchor.inclusion_path.map((entry) => text(entry) ?? "");
  if (!verifyInclusion(leafHex, num(anchor.leaf_index)!, num(anchor.tree_size)!, path, text(anchor.tree_head) ?? "")) {
    layer.failures.push(
      "inclusion proof does not rebuild the checkpoint head: the redemption is not in the log this receipt names",
    );
  }
  checkCheckpointSignature(anchor, trustStore, mode, layer);

  for (const checkpoint of (state?.checkpoints as JsonValue[] | undefined) ?? []) {
    if (!isObject(checkpoint) || checkpoint.log_id !== anchor.log_id) continue;
    if (canonicalText(checkpoint.tree_size ?? null) === canonicalText(anchor.tree_size ?? null) && checkpoint.tree_head !== anchor.tree_head) {
      layer.failures.push(
        `log ${canonicalText(anchor.log_id ?? null)} presented two different heads at size ` +
          `${canonicalText(anchor.tree_size ?? null)}: the append-only property is violated, which is equivocation`,
      );
    }
    if (checkpoint.tree_head === anchor.tree_head && canonicalText(checkpoint.tree_size ?? null) !== canonicalText(anchor.tree_size ?? null)) {
      layer.failures.push(
        `the same head is claimed at size ${canonicalText(checkpoint.tree_size ?? null)} and ` +
          `${canonicalText(anchor.tree_size ?? null)}: one of the two checkpoints is false`,
      );
    }
  }
  for (const redemption of (state?.redemptions as JsonValue[] | undefined) ?? []) {
    if (!isObject(redemption) || redemption.receipt_id !== receipt.receipt_id) continue;
    if (present(redemption.tree_head) && redemption.tree_head !== anchor.tree_head) {
      layer.failures.push(
        "this receipt is anchored under two different heads: the log gave two answers for one receipt, which is equivocation",
      );
    }
  }
  return layer;
}

function checkCheckpointSignature(anchor: Obj, trustStore: Obj | undefined, mode: string, layer: Layer): void {
  if (!trustStore) {
    if (mode === MODE_HIGH_ASSURANCE) {
      layer.undecidable.push(
        "no accepted-log policy supplied, so no checkpoint can be attributed to a neutral operator",
      );
    } else {
      layer.notes.push("anchor is self-asserted: no accepted-log policy was supplied, so the checkpoint is not attributable to a neutral operator");
    }
    return;
  }
  const entry = acceptedLog(trustStore, anchor.log_id);
  if (!entry) {
    layer.undecidable.push(`log ${canonicalText(anchor.log_id ?? null)} is not in the accepted trust store: the checkpoint is self-asserted`);
    return;
  }
  const status = text(entry.status) ?? "accepted";
  if (status !== "accepted") {
    layer.undecidable.push(`log ${canonicalText(anchor.log_id ?? null)} is listed with status ${JSON.stringify(status)}, not accepted`);
    return;
  }
  if (anchor.policy_id !== trustStore.policy_id) {
    layer.undecidable.push(
      `anchor names policy ${canonicalText(anchor.policy_id ?? null)}, the trust store is ` +
        `${canonicalText(trustStore.policy_id ?? null)}: the receipt was anchored against a different policy`,
    );
  }
  const signature = anchor.checkpoint_signature;
  if (!isObject(signature) || CHECKPOINT_SIGNATURE_KEYS.some((key) => !(key in signature))) {
    layer.undecidable.push(`checkpoint_signature must carry ${CHECKPOINT_SIGNATURE_KEYS.join(", ")}`);
    return;
  }
  const pinned = new Map<string, Obj>();
  for (const item of (entry.checkpoint_keys as JsonValue[] | undefined) ?? []) {
    if (isObject(item) && typeof item.key_id === "string") pinned.set(item.key_id, item);
  }
  const key = pinned.get(text(signature.key_id) ?? "");
  if (!key) {
    layer.undecidable.push(
      `checkpoint key ${canonicalText(signature.key_id ?? null)} is not pinned by policy for ` +
        `${canonicalText(anchor.log_id ?? null)}: the signature comes from a key this deployment does not accept`,
    );
    return;
  }
  let publicKey: Uint8Array;
  try {
    publicKey = hexToBytesStrict(text(key.public_key) ?? "");
  } catch {
    publicKey = new Uint8Array();
  }
  if (publicKey.length === 0) {
    layer.undecidable.push("the pinned checkpoint key is not valid hex");
    return;
  }
  if (keyId(publicKey) !== signature.key_id) {
    layer.failures.push("checkpoint key_id does not match the public key pinned under that name");
  }
  if (!signatureVerifies(text(signature.alg) ?? "", publicKey, signature.value, checkpointStatement(anchor))) {
    layer.failures.push(
      `${canonicalText(signature.alg ?? null)} checkpoint signature does not verify over the checkpoint statement`,
    );
  }
}

function checkClearing(receipt: Obj, anchor: JsonValue | undefined, state: Obj | undefined, mode: string): Layer {
  const layer = new Layer();
  if (anchor === undefined || anchor === null) {
    if (mode === MODE_HIGH_ASSURANCE) {
      layer.undecidable.push("no global ordering proof: single use of the capability token is not established");
    } else {
      layer.notes.push("no global ordering proof: local mode allows a receipt that makes no single-use claim");
    }
    return layer;
  }
  const leaf = isObject(anchor) ? anchor.leaf : undefined;
  if (!isObject(leaf)) {
    layer.undecidable.push("anchor carries no leaf, so no redemption is named");
    return layer;
  }
  if (leaf.receipt_id !== receipt.receipt_id) {
    layer.failures.push("anchor leaf names a different receipt: the ordering proof covers another redemption");
  }
  const observation = isObject(receipt.receiver_observation) ? receipt.receiver_observation : undefined;
  if (leaf.attempt_id !== observation?.attempt_id) {
    layer.failures.push("anchor leaf names a different attempt than the receiver observed");
  }
  for (const redemption of (state?.redemptions as JsonValue[] | undefined) ?? []) {
    if (!isObject(redemption) || redemption.jti !== leaf.jti) continue;
    const anchorLog = isObject(anchor) ? anchor.log_id : undefined;
    if (redemption.log_id !== anchorLog) {
      layer.failures.push(
        `cross-silo duplicate: jti ${canonicalText(leaf.jti ?? null)} is also anchored in ` +
          `${canonicalText(redemption.log_id ?? null)}, so one single-use token was redeemed in two logs`,
      );
    } else if (redemption.receipt_id !== leaf.receipt_id) {
      layer.failures.push(
        `duplicate redemption: jti ${canonicalText(leaf.jti ?? null)} is already anchored by receipt ` +
          `${canonicalText(redemption.receipt_id ?? null)} at global sequence ` +
          `${canonicalText(redemption.global_sequence ?? null)}`,
      );
    } else if (canonicalText(redemption.global_sequence ?? null) !== canonicalText(leaf.global_sequence ?? null)) {
      layer.failures.push(
        `duplicate redemption: jti ${canonicalText(leaf.jti ?? null)} appears at global sequences ` +
          `${canonicalText(redemption.global_sequence ?? null)} and ${canonicalText(leaf.global_sequence ?? null)}`,
      );
    } else {
      layer.notes.push(
        `idempotent: jti ${canonicalText(leaf.jti ?? null)} at global sequence ` +
          `${canonicalText(leaf.global_sequence ?? null)} is already in the clearing view, so this is the same redemption and not a second one`,
      );
    }
  }
  return layer;
}

function checkWimseV3(receipt: Obj, publicKey: Uint8Array, options: Options, checks: Checks): void {
  const mode = options.mode ?? MODE_LOCAL;
  const maxAge = options.maxStatusAgeSeconds ?? STATUS_MAX_AGE_SECONDS;
  const observation = isObject(receipt.receiver_observation) ? receipt.receiver_observation : undefined;
  let effectiveAge = maxAge;
  const policyNotes: string[] = [];
  const trustStore = options.trustStore;
  if (trustStore && observation) {
    const source = acceptedStatusSource(trustStore, observation.source_id);
    if (!source) {
      policyNotes.push(
        `source_id ${canonicalText(observation.source_id ?? null)} is not an accepted status anchor in ` +
          `${canonicalText(trustStore.policy_id ?? null)}: the status answer comes from an operator this deployment does not accept`,
      );
    } else {
      const versions = Array.isArray(source.source_versions) ? source.source_versions : [];
      if (versions.length > 0 && !versions.some((version) => version === observation.source_version)) {
        policyNotes.push(
          `source_version ${canonicalText(observation.source_version ?? null)} is not one of the versions ` +
            `accepted for ${canonicalText(source.source_id ?? null)}`,
        );
      }
      const policyAge = num(source.max_age_seconds);
      if (policyAge !== undefined && Number.isInteger(policyAge) && policyAge >= 0) {
        effectiveAge = effectiveAge <= 0 ? policyAge : Math.min(effectiveAge, policyAge);
      }
    }
  }
  checkWimseV2Plus(receipt, publicKey, effectiveAge, PROFILE_WIMSE_V3, checks, options);
  checks.authority.undecidable.push(...policyNotes);

  checks.anchor = checkAnchor(receipt, receipt.anchor, trustStore, options.state, mode);
  checks.clearing = checkClearing(receipt, receipt.anchor, options.state, mode);
}

function finishAuthorization(
  receipt: Obj,
  checks: Checks,
  options: Options,
  signatureVerdict: string | null,
): void {
  const integrity = checks.integrityVerdict;
  const keyring =
    options.keyring === undefined
      ? { keys: {} as Record<string, Uint8Array>, identities: {} as Record<string, string>, problems: [] as string[] }
      : loadKeyring(options.keyring);
  for (const problem of keyring.problems) checks.authority.undecidable.push(`keyring: ${problem}`);
  const keys = keyring.keys;
  const verifySignature = (alg: string, key: Uint8Array, sigHex: string, message: Uint8Array): boolean =>
    signatureVerifies(alg, key, sigHex, message);
  const documents =
    options.snapshotDocuments ?? (options.snapshotDocument === undefined ? [] : [options.snapshotDocument]);
  const sources = options.snapshotSources ?? [];
  const snapshots = documents.map((document, index) =>
    loadSnapshot(document, keys, verifySignature, sources[index] ?? null),
  );
  for (const loaded of snapshots) {
    if (!loaded.verified) {
      checks.authority.notes.push(`authority state is not verified and was not read as evidence: ${loaded.why}`);
    }
  }
  const verified = snapshots.filter((loaded) => loaded.verified);
  let revocationApplication = null;
  if (options.revocationApplications && options.revocationApplications.length > 0) {
    const bound =
      verified.length === 1
        ? (verified[0]!.document as Record<string, unknown>)
        : options.statusResponse !== undefined && options.statusResponse !== null
          ? (options.statusResponse as Record<string, unknown>)
          : null;
    revocationApplication = loadApplication(options.revocationApplications, verifySignature, {
      keys,
      publicKey: options.revocationApplicationKey ?? null,
      expectedVerifierId: options.revocationVerifierId ?? null,
      statusRecord: bound,
      requireReference: true,
    });
    if (!revocationApplication.verified) {
      checks.authority.notes.push(
        `revocation application is not usable: ${revocationApplication.why}`,
      );
    }
  }
  const verifierMembership =
    options.verifierMembership === undefined || options.verifierMembership === null
      ? null
      : loadMembership(options.verifierMembership);
  if (verifierMembership !== null && verifierMembership.problems.length > 0) {
    for (const problem of verifierMembership.problems) {
      checks.authority.notes.push(`verifier membership: ${problem}`);
    }
  }
  if (revocationApplication !== null && options.revocationCommit !== undefined && options.revocationCommit !== null) {
    attachCommit(revocationApplication, options.revocationCommit, verifierMembership, keys);
    if (revocationApplication.commitOk !== true) {
      checks.authority.notes.push(`revocation commit: ${revocationApplication.commitWhy}`);
    }
  }
  let orderingDecision: Record<string, unknown> | null =
    (options.decisionCommit as Record<string, unknown> | undefined) ?? null;
  let orderingProblem: string | null = null;
  if (options.decisionCommit !== undefined && options.decisionCommit !== null) {
    const boundDecision = bindDecision(options.decisionCommit, receipt as Record<string, unknown>, verifierMembership, keys);
    orderingDecision = boundDecision.commit;
    orderingProblem = boundDecision.problem;
    if (orderingProblem !== null) checks.authority.notes.push(`decision commit: ${orderingProblem}`);
  }
  const authorization = evaluateAuthorization(receipt as never, {
    integrity,
    signatureVerdict,
    keys,
    verifier: verifySignature,
    policy: options.policy ?? null,
    evaluateAt: options.evaluateAt ?? null,
    snapshot: verified.length === 1 ? verified[0]! : null,
    snapshots: verified,
    identities: keyring.identities,
    policyDocument: options.policyDocument ?? null,
    admission: options.admission ?? null,
    signerKeyId: options.signerKeyId ?? null,
    expectedPayloadHash: options.expectedPayloadHash ?? null,
    maxDepth: options.maxDepth ?? 0,
    publication: options.authorityPublication,
    publicationKey: options.authorityPublicationKey ?? null,
    publicationLogId: options.authorityPublicationLogId ?? null,
    requireAppendOnly: options.requireAppendOnlyRevocation === true,
    publicationError: options.authorityPublicationError ?? null,
    revocationApplication,
    verifierMembership,
    verifierKeys: keys,
    verifierCheckpoint: (options.verifierCheckpoint as Record<string, unknown> | undefined) ?? null,
    decisionCommit: orderingDecision,
    decisionProblem: orderingProblem,
    requireVerifierOrdering: options.requireVerifierOrdering === true,
  });
  checks.authorization = authorization;
  checks.requireAuthorizedExecution =
    options.requireAuthorizedExecution === true || receipt.schema === V6 || receipt.schema === V7;
  checks.authority.failures.push(...authorization.failures);
  if (checks.requireAuthorizedExecution) {
    if (authorization.authorized_execution === "contradicted") {
      checks.authority.failures.push("authorized execution was required and is contradicted by this receipt");
    } else if (authorization.authorized_execution !== "established") {
      const gaps = authorization.rule_set
        .filter((name) => authorization.dimensions[name]?.state !== "established")
        .map((name) => `${name} ${authorization.dimensions[name]?.state ?? "not_established"}`);
      checks.authority.undecidable.push(
        "authorized execution was required and is not established: " + gaps.join(", "),
      );
    }
  } else {
    checks.authority.undecidable.push(...authorization.undecidable);
  }
  checks.notes.push(...authorization.notes);
}

function checkBase(receipt: Obj, publicKey: Uint8Array, maxAge: number, checks: Checks, options: Options = {}): void {
  const schema = receipt.schema;
  const { algorithm, value } = signatureBlock(receipt);
  if (!admitAlgorithm(algorithm, receipt, checks)) {
    // The algorithm is refused, and the authorization questions still have
    // answers: "not checked" is one of them, and it is not the same as "no
    // receipt". Only the rule sets that ask these questions are answered here.
    if (schema === V4 || schema === ED25519_V1 || schema === V5 || schema === V6 || schema === V7) {
      finishAuthorization(receipt, checks, options, null);
    }
    return;
  }
  const body = bodyOf(receipt);

  if (schema === V5 || schema === V6 || schema === V7) {
    // A receipt that carries an authority object always gets a set of
    // dimension answers, even when the bytes fail first: "the signature is
    // forged" and "the signature could not be checked" are different answers,
    // and a caller reading a null here would have to guess which.
    const required = ["receipt_id", "issued_at", "action", "decision", "observed_status", "merkle_root", "authority"];
    if (schema === V7) required.push("delegation");
    const missing = required.filter((key) => !(key in receipt));
    if (missing.length > 0) {
      checks.integrity.undecidable.push(`receipt is missing ${missing.join(", ")}`);
      finishAuthorization(receipt, checks, options, null);
      return;
    }
    if (!isObject(receipt.action) || !isObject(receipt.observed_status) || !isObject(receipt.authority)) {
      checks.integrity.undecidable.push("action, observed_status or authority is not an object");
      finishAuthorization(receipt, checks, options, null);
      return;
    }
    if (schema === V7 && !Array.isArray(receipt.delegation)) {
      checks.integrity.undecidable.push("delegation is not an array");
      finishAuthorization(receipt, checks, options, null);
      return;
    }
    const absent = V4_ACTION_KEYS.filter((key) => !present((receipt.action as Obj)[key]));
    if (absent.length > 0) {
      checks.integrity.undecidable.push(`action is missing ${absent.join(", ")}`);
      finishAuthorization(receipt, checks, options, null);
      return;
    }
    const status = receipt.observed_status as Obj;
    const absentStatus = V4_STATUS_KEYS.filter((key) => !(key in status));
    if (absentStatus.length > 0) {
      checks.integrity.undecidable.push(`observed_status is missing ${absentStatus.join(", ")}`);
      finishAuthorization(receipt, checks, options, null);
      return;
    }
    if (receipt.decision !== "Allow" && receipt.decision !== "Deny") {
      checks.integrity.undecidable.push(`decision is ${canonicalText(receipt.decision ?? null)}, expected Allow or Deny`);
      finishAuthorization(receipt, checks, options, null);
      return;
    }
    const expected = rootFor(schema, receipt);
    if (receipt.merkle_root !== expected) {
      checks.integrity.failures.push(`merkle root is ${canonicalText(receipt.merkle_root ?? null)}, recomputed ${expected}`);
    }
    const signatureOk = signatureVerifies(algorithm!, publicKey, value!, body);
    if (!signatureOk) {
      checks.integrity.failures.push(`${algorithm} signature does not verify over the receipt body`);
    }
    const signatureVerdict = signatureOk ? PASS : FAIL;
    if (checks.integrity.failures.length > 0) {
      finishAuthorization(receipt, checks, options, signatureVerdict);
      return;
    }

    checks.authorityEvaluated = true;
    if (status.reported_mode === "policy_constant") {
      const empty = ["source_id", "response_digest"].filter((key) => !present(status[key]));
      if (empty.length > 0) {
        checks.authority.undecidable.push(
          `reported_mode is policy_constant but ${empty.join(", ")} is empty: a constant answer that names no source cannot be checked`,
        );
      }
    }
    if (status.reason_code === "revoked" && status.revoked_at === null) {
      checks.authority.undecidable.push(
        "reason_code is revoked but revoked_at is null: when the revocation took effect is not recorded, so a decision taken before it cannot be told from one after",
      );
    }
    const age = freshness(status.recorded_at, receipt.issued_at, maxAge);
    checks.authority.failures.push(...age.failures);
    checks.authority.undecidable.push(...age.undecidable);
    checks.staleFindings.push(...age.stale);
    finishAuthorization(receipt, checks, options, signatureVerdict);
    return;
  }

  if (schema === V4 || schema === ED25519_V1) {
    // Every return below finishes the authorization report, including the ones
    // that stop before the signature is examined. A base receipt that fails a
    // structural rule still has dimension answers -- "not checked" among them --
    // and a caller reading null here would have to guess which. The Python
    // verifier answers these questions for the same bytes, so a null here is
    // also an interoperability difference rather than a different rendering.
    const missing = ["receipt_id", "issued_at", "action", "decision", "observed_status", "merkle_root"].filter(
      (key) => !(key in receipt),
    );
    if (missing.length > 0) {
      checks.integrity.undecidable.push(`receipt is missing ${missing.join(", ")}`);
      finishAuthorization(receipt, checks, options, null);
      return;
    }
    if (!isObject(receipt.action) || !isObject(receipt.observed_status)) {
      checks.integrity.undecidable.push("action or observed_status is not an object");
      finishAuthorization(receipt, checks, options, null);
      return;
    }
    if ("diagnostics" in receipt && !isObject(receipt.diagnostics)) {
      checks.integrity.undecidable.push("diagnostics is present but is not an object");
      finishAuthorization(receipt, checks, options, null);
      return;
    }
    const absentAction = V4_ACTION_KEYS.filter((key) => !present((receipt.action as Obj)[key]));
    if (absentAction.length > 0) {
      checks.integrity.undecidable.push(`action is missing ${absentAction.join(", ")}`);
      finishAuthorization(receipt, checks, options, null);
      return;
    }
    const status = receipt.observed_status as Obj;
    const absentStatus = V4_STATUS_KEYS.filter((key) => !(key in status));
    if (absentStatus.length > 0) {
      checks.integrity.undecidable.push(`observed_status is missing ${absentStatus.join(", ")}`);
      finishAuthorization(receipt, checks, options, null);
      return;
    }
    if (receipt.decision !== "Allow" && receipt.decision !== "Deny") {
      checks.integrity.undecidable.push(`decision is ${canonicalText(receipt.decision ?? null)}, expected Allow or Deny`);
      finishAuthorization(receipt, checks, options, null);
      return;
    }
    const expected = merkleRoot(v4Leaves(receipt));
    if (receipt.merkle_root !== expected) {
      checks.integrity.failures.push(`merkle root is ${canonicalText(receipt.merkle_root ?? null)}, recomputed ${expected}`);
    }
    const signatureOkHere = signatureVerifies(algorithm!, publicKey, value, body);
    if (!signatureOkHere) {
      checks.integrity.failures.push(`${algorithm} signature does not verify over the receipt body`);
    }
    if (checks.integrity.failures.length > 0) {
      finishAuthorization(receipt, checks, options, signatureOkHere ? PASS : FAIL);
      return;
    }

    checks.authorityEvaluated = true;
    if (status.reported_mode === "policy_constant") {
      const empty = ["source_id", "response_digest"].filter((key) => !present(status[key]));
      if (empty.length > 0) {
        checks.authority.undecidable.push(
          `reported_mode is policy_constant but ${empty.join(", ")} is empty: a constant answer that names no source cannot be checked`,
        );
      }
    }
    if (status.reason_code === "revoked" && (status.revoked_at === null || status.revoked_at === undefined)) {
      checks.authority.undecidable.push(
        "reason_code is revoked but revoked_at is null: when the revocation took effect is not recorded, " +
          "so a decision taken before it cannot be told from one after",
      );
    }
    const age = freshness(status.recorded_at, receipt.issued_at, maxAge);
    checks.authority.failures.push(...age.failures);
    checks.authority.undecidable.push(...age.undecidable);
    checks.staleFindings.push(...age.stale);
    finishAuthorization(receipt, checks, options, checks.integrity.failures.length > 0 ? FAIL : PASS);
    return;
  }

  if (typeof schema === "string" && V3_SCHEMAS.includes(schema)) {
    const leaves = receipt.leaves;
    if (!Array.isArray(leaves) || leaves.length === 0) {
      checks.integrity.undecidable.push("receipt carries no leaves");
      return;
    }
    const domain = isObject(receipt.merkle_domain) ? receipt.merkle_domain : {};
    if (domain.leaf_prefix !== "nti-s5-leaf-v1:" || domain.node_prefix !== "nti-s5-node-v1:") {
      checks.integrity.undecidable.push("merkle_domain does not name this project's prefixes");
      return;
    }
    const hexLeaves = leaves.map((leaf) => text(leaf) ?? "");
    const expected = merkleRoot(hexLeaves);
    if (receipt.merkle_root !== expected) {
      checks.integrity.failures.push(`merkle root is ${canonicalText(receipt.merkle_root ?? null)}, recomputed ${expected}`);
    }
    if (!signatureVerifies(algorithm!, publicKey, value, body)) {
      checks.integrity.failures.push(`${algorithm} signature does not verify over the receipt body`);
    }
    return;
  }

  checks.integrity.undecidable.push(`schema ${JSON.stringify(schema ?? null)} is not one this tool implements`);
}

export interface Report {
  claims: AuthorizationReport | null;
  verdict: string;
  integrity: string;
  authority: string;
  authority_evaluated: boolean;
  authority_applicable: boolean;
  authority_evidence: string | null;
  anchor: string | null;
  clearing: string | null;
  // Why the verdict came out as it did, as codes. Present even when empty, so a
  // caller can read one key rather than infer absence.
  reasons: string[];
  failures: string[];
  undecidable: string[];
  notes: string[];
  exit: number;
  profile: string | null;
  authorization_status: string | null;
  authorization_comparison: string;
  authorization_comparison_basis: string;
  requires_authorized_execution: boolean;
}

function applyStatusResponse(checks: Checks, receipt: Obj, options: Options): void {
  // Three states, not two. A supplied response that contradicts the receipt is a
  // failure; one that cannot be tied to it is an unknown; and when none is
  // supplied the receiver is told which question it answered -- the issuer's
  // account of the status, or the source's own statement.
  if (options.statusResponse !== undefined && options.statusResponse !== null) {
    const keyring =
      options.keyring === undefined
        ? { keys: {} as Record<string, Uint8Array> }
        : loadKeyring(options.keyring);
    const loaded = loadStatusResponse(
      options.statusResponse,
      (alg, key, sigHex, message) => signatureVerifies(alg, key, sigHex, message),
      options.statusKey ?? null,
      keyring.keys,
    );
    const findings = checkAgainstReceipt(loaded, receipt as never, {
      maxAge: options.maxStatusAgeSeconds ?? STATUS_MAX_AGE_SECONDS,
      expectedSource: options.statusSource ?? null,
      acceptedVersions: options.acceptedStatusVersions ?? null,
    });
    checks.authority.failures.push(...findings.failures);
    checks.authority.undecidable.push(...findings.undecidable);
    checks.staleFindings.push(...findings.stale);
    checks.authorityEvidence = loaded.verified ? EVIDENCE_STATUS_SOURCE : EVIDENCE_UNVERIFIED_SOURCE;
    if (loaded.verified && loaded.document !== null) {
      checks.notes.push(
        `status response verified: signed by ${JSON.stringify(loaded.document.source_id ?? null)} under ` +
          `${JSON.stringify(loaded.signer_key_id)}, hashing to ${statusDigest(loaded.document)}`,
      );
    }
    return;
  }
  if (options.requireStatusResponse === true) {
    checks.authority.undecidable.push(
      "a signed status response was required and none was supplied: the authority question was " +
        "answered, if at all, from the issuer's own account of what the source said",
    );
    checks.authorityEvidence = EVIDENCE_ABSENT;
    return;
  }
  if (checks.authorityApplicable && checks.authorityEvaluated) {
    checks.authorityEvidence = EVIDENCE_ISSUER_ACCOUNT;
  }
  if (checks.authorityVerdict === PASS) {
    checks.notes.push(
      "authority PASS rests on status provenance the issuer wrote into the receipt. Those fields are " +
        "root-bound, so they cannot be edited; they are still the issuer's account. Pass " +
        "--status-evidence to require the status source's own signature",
    );
  }
}

export function verify(receiptText: string, publicKey: Uint8Array, options: Options = {}): Report {
  const parsed = parseStrict(receiptText);
  if (!isObject(parsed)) throw new JsonSyntaxError("receipt is not a JSON object");
  const checks = new Checks();
  const declared = text(parsed.profile);
  const requested = options.profile;

  if (requested === V4 && declared === undefined) {
    checkBase(parsed, publicKey, options.maxStatusAgeSeconds ?? STATUS_MAX_AGE_SECONDS, checks, options);
  } else if (requested && requested !== declared) {
    checks.integrity.undecidable.push(outOfScope(declared, parsed, requested));
  } else if (declared === PROFILE_WIMSE_V1) {
    checkWimseV1(parsed, publicKey, checks, options);
  } else if (declared === PROFILE_WIMSE_V2) {
    checkWimseV2Plus(parsed, publicKey, options.maxStatusAgeSeconds ?? STATUS_MAX_AGE_SECONDS, PROFILE_WIMSE_V2, checks, options);
  } else if (declared === PROFILE_WIMSE_V3) {
    checkWimseV3(parsed, publicKey, options, checks);
  } else if (declared === ED25519_V1) {
    checkBase(parsed, publicKey, options.maxStatusAgeSeconds ?? STATUS_MAX_AGE_SECONDS, checks, options);
  } else if (declared !== undefined) {
    checks.integrity.undecidable.push(outOfScope(declared, parsed, requested));
  } else {
    checkBase(parsed, publicKey, options.maxStatusAgeSeconds ?? STATUS_MAX_AGE_SECONDS, checks, options);
  }

  const wimseProfile = [PROFILE_WIMSE_V1, PROFILE_WIMSE_V2, PROFILE_WIMSE_V3].includes(declared ?? "");
  checks.authorityApplicable =
    wimseProfile ||
    parsed.schema === V6 ||
    Boolean(parsed.observed_status ?? parsed.receiver_observation ?? options.statusResponse);
  applyStatusResponse(checks, parsed, options);
  const verdict = checks.finalVerdict;
  const comparison = comparisonStatus(parsed, options.expectedPayloadHash ?? null);
  return {
    claims: checks.authorization,
    verdict,
    integrity: checks.integrityVerdict,
    authority: checks.authorityVerdict,
    authority_evaluated: checks.authorityEvaluated,
    authority_applicable: checks.authorityApplicable,
    authority_evidence: checks.authorityEvidence,
    anchor: checks.anchorVerdict,
    clearing: checks.clearingVerdict,
    reasons: checks.reasonCodes,
    failures: checks.failures,
    undecidable: checks.undecidable,
    notes: [...checks.notes, ...checks.integrity.notes, ...checks.authority.notes, ...(checks.anchor?.notes ?? []), ...(checks.clearing?.notes ?? [])],
    exit: exitFor(verdict),
    profile: declared ?? null,
    authorization_status: checks.authorization?.authorized_execution ?? null,
    authorization_comparison: comparison.status,
    authorization_comparison_basis: comparison.basis,
    requires_authorized_execution: checks.requireAuthorizedExecution,
  };
}

export { DuplicateKeyError, JsonSyntaxError, hexToBytes, bytesToHex };
