/**
 * Ordering evidence: quorum commits, checkpoints, and which event came first.
 *
 * This is the TypeScript counterpart of `nti_conformance/ordering.py`. Both
 * implementations verify the same signed bytes and answer with the same words,
 * and the parity suite (`interop/verifier-ordering/verify_cases.py`) runs both
 * over identical fixtures.
 *
 * A commit is usable only when a quorum of the replica set the *receiver*
 * configured has signed the same position for the same entry. Ordering is then
 * arithmetic on positions inside one log and one epoch. Nothing here reads a
 * clock: `recorded_at` travels inside the entry because operators need it, and
 * no branch consults it.
 */

import { createHash } from "node:crypto";

import { canonicalBytes } from "./canonical.ts";
import { JsonNumber, type JsonValue } from "./json-strict.ts";
import { sha256Hex, verifyInclusion } from "./merkle.ts";
import { signatureVerifies } from "./pqc.ts";

export const MEMBERSHIP = "nti.verifier.membership/1";
export const ENTRY = "nti.verifier.log-entry/1";
export const COMMIT = "nti.verifier.commit/1";
export const CHECKPOINT = "nti.verifier.checkpoint/1";
export const ALG = "ML-DSA-87";

export const KIND_REVOCATION_APPLIED = "revocation.applied";
export const KIND_AUTHORIZATION_DECISION = "authorization.decision";
export const KIND_AUTHORITY_STATE_APPLIED = "authority.state.applied";
/** The moment the verifier accepted a revocation for processing. */
export const KIND_REVOCATION_RECEIVED = "revocation.received";
export const KINDS = [
  KIND_REVOCATION_APPLIED,
  KIND_AUTHORIZATION_DECISION,
  KIND_AUTHORITY_STATE_APPLIED,
  KIND_REVOCATION_RECEIVED,
];

export const ORDER_BEFORE = "ordered_before";
export const ORDER_AFTER = "ordered_after";
export const ORDER_CONFLICTING = "order_conflicting";
export const ORDER_UNAVAILABLE = "order_unavailable";

export const REASON_MISSING = "commit_missing";
export const REASON_INVALID = "commit_invalid";
export const REASON_QUORUM = "quorum_unavailable";
export const REASON_DUPLICATE_REPLICA = "duplicate_replica_ack";
export const REASON_UNKNOWN_REPLICA = "unknown_replica";
export const REASON_WRONG_VERIFIER = "different_logical_verifier";
export const REASON_WRONG_MEMBERSHIP = "membership_mismatch";
export const REASON_CROSS_EPOCH = "cross_epoch";
export const REASON_CONFLICTING = "conflicting_entries_at_one_position";
export const REASON_SAME_EVENT = "same_event_both_sides";
export const REASON_CHECKPOINT = "checkpoint_invalid";
export const REASON_ANCHOR = "anchor_invalid";
export const REASON_STALE = "commit_stale_against_checkpoint";
export const REASON_SEQUENCE = "sequence_mismatch";
export const REASON_HISTORY = "history_does_not_chain";
export const REASON_MALFORMED = "commit_malformed";

const HEX = new Set("0123456789abcdef".split(""));
const ZERO_HASH = "0".repeat(64);

function isHex(value: unknown, length: number): boolean {
  return typeof value === "string" && value.length === length && [...value].every((char) => HEX.has(char));
}

function isDigest(value: unknown): boolean {
  return typeof value === "string" && value.startsWith("sha256:") && isHex(value.slice(7), 64);
}

function count(value: unknown): number | null {
  if (value instanceof JsonNumber) return value.isInteger ? value.value : Number.NaN;
  if (typeof value === "number" && Number.isInteger(value)) return value;
  return null;
}

function obj(value: unknown): Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {};
}

function arr(value: unknown): unknown[] {
  return Array.isArray(value) ? value : [];
}

function meaningful(value: unknown): boolean {
  return typeof value === "string" && value.trim() !== "";
}

export function digestOf(document: JsonValue): string {
  return "sha256:" + sha256Hex(canonicalBytes(document));
}

export interface Membership {
  logicalVerifierId: string;
  configurationVersion: number;
  required: number;
  total: number;
  replicas: Map<string, string>;
  digest: string;
  problems: string[];
}

export function loadMembership(document: unknown): Membership {
  const problems: string[] = [];
  const source = obj(document);
  if (source.schema !== MEMBERSHIP) {
    problems.push(`schema is ${JSON.stringify(source.schema ?? null)}, expected ${JSON.stringify(MEMBERSHIP)}`);
  }
  const logical = meaningful(source.logical_verifier_id) ? String(source.logical_verifier_id) : "";
  if (logical === "") problems.push("logical_verifier_id is absent");
  let version = count(source.configuration_version) ?? 0;
  if (version < 1) {
    problems.push("configuration_version must be a positive integer");
    version = 0;
  }
  const quorum = obj(source.quorum);
  let required = count(quorum.required) ?? 0;
  const of = count(quorum.of);
  const replicas = new Map<string, string>();
  const listed = arr(source.replicas);
  if (listed.length === 0) problems.push("replicas must be a non-empty list");
  for (const item of listed) {
    const entry = obj(item);
    const replicaId = entry.replica_id;
    const key = entry.key_id;
    if (!meaningful(replicaId)) {
      problems.push("a replica entry has no replica_id");
      continue;
    }
    if (!isDigest(key)) {
      problems.push(`replica ${JSON.stringify(replicaId)} has no sha256: key_id`);
      continue;
    }
    if (replicas.has(String(replicaId))) {
      problems.push(`replica ${JSON.stringify(replicaId)} is listed twice`);
      continue;
    }
    replicas.set(String(replicaId), String(key));
  }
  if (required < 1) {
    problems.push("quorum.required must be a positive integer");
    required = 0;
  }
  if (of === null || of !== replicas.size) {
    problems.push(`quorum.of must equal the number of replicas (${replicas.size})`);
  }
  if (required > replicas.size) problems.push("quorum.required exceeds the number of replicas");
  const body: JsonValue = {
    schema: MEMBERSHIP,
    logical_verifier_id: logical,
    configuration_version: version,
    quorum: { required: required, of: replicas.size },
    replicas: [...replicas.keys()]
      .sort()
      .map((replicaId) => ({ replica_id: replicaId, key_id: replicas.get(replicaId) as string })),
  } as unknown as JsonValue;
  return {
    logicalVerifierId: logical,
    configurationVersion: version,
    required,
    total: replicas.size,
    replicas,
    digest: "sha256:" + sha256Hex(canonicalBytes(body)),
    problems,
  };
}

export function entryBody(entry: Record<string, unknown>): Uint8Array {
  return canonicalBytes({
    schema: entry.schema ?? null,
    logical_verifier_id: entry.logical_verifier_id ?? null,
    epoch: entry.epoch ?? null,
    sequence: entry.sequence ?? null,
    event_id: entry.event_id ?? null,
    kind: entry.kind ?? null,
    record_digest: entry.record_digest ?? null,
    subject_digest: entry.subject_digest ?? null,
    recorded_at: entry.recorded_at ?? null,
    prev_hash: entry.prev_hash ?? null,
  } as unknown as JsonValue);
}

export function entryDigest(entry: Record<string, unknown>): string {
  return "sha256:" + sha256Hex(entryBody(entry));
}

export function commitStatement(fields: {
  logicalVerifierId: string;
  membershipDigest: string;
  epoch: number;
  sequence: number;
  eventId: string;
  entryDigestHex: string;
  root: string;
  treeSize: number;
}): Uint8Array {
  return canonicalBytes({
    purpose: COMMIT,
    logical_verifier_id: fields.logicalVerifierId,
    membership_digest: fields.membershipDigest,
    epoch: fields.epoch,
    sequence: fields.sequence,
    event_id: fields.eventId,
    entry_digest: fields.entryDigestHex,
    root: fields.root,
    tree_size: fields.treeSize,
  } as unknown as JsonValue);
}

export function checkpointStatement(checkpoint: Record<string, unknown>): Uint8Array {
  return canonicalBytes({
    purpose: CHECKPOINT,
    logical_verifier_id: checkpoint.logical_verifier_id ?? null,
    membership_digest: checkpoint.membership_digest ?? null,
    epoch: checkpoint.epoch ?? null,
    sequence: checkpoint.sequence ?? null,
    root: checkpoint.root ?? null,
    tree_size: checkpoint.tree_size ?? null,
    previous_checkpoint_digest: checkpoint.previous_checkpoint_digest ?? null,
  } as unknown as JsonValue);
}

export function checkpointDigest(checkpoint: Record<string, unknown>): string {
  const body = {
    schema: checkpoint.schema ?? null,
    logical_verifier_id: checkpoint.logical_verifier_id ?? null,
    membership_digest: checkpoint.membership_digest ?? null,
    epoch: checkpoint.epoch ?? null,
    sequence: checkpoint.sequence ?? null,
    root: checkpoint.root ?? null,
    tree_size: checkpoint.tree_size ?? null,
    previous_checkpoint_digest: checkpoint.previous_checkpoint_digest ?? null,
  } as unknown as JsonValue;
  return "sha256:" + sha256Hex(canonicalBytes(body));
}

export interface Checked {
  document: Record<string, unknown> | null;
  ok: boolean;
  reasons: string[];
  problems: string[];
  signers: string[];
  epoch: number | null;
  sequence: number | null;
  entryDigest: string | null;
  root: string | null;
  treeSize: number | null;
}

function emptyChecked(): Checked {
  return {
    document: null,
    ok: false,
    reasons: [],
    problems: [],
    signers: [],
    epoch: null,
    sequence: null,
    entryDigest: null,
    root: null,
    treeSize: null,
  };
}

export function why(checked: Checked): string {
  return checked.problems.length > 0 ? checked.problems.join("; ") : "verified";
}

interface AckResult {
  signers: string[];
  problems: string[];
  reasons: string[];
}

function checkAcks(
  statement: Uint8Array,
  acks: unknown,
  membership: Membership,
  keys: Record<string, Uint8Array>,
): AckResult {
  const result: AckResult = { signers: [], problems: [], reasons: [] };
  const list = arr(acks);
  if (list.length === 0) {
    result.problems.push("no replica acked this document");
    result.reasons.push(REASON_QUORUM);
    return result;
  }
  const seen = new Set<string>();
  for (const candidate of list) {
    if (typeof candidate !== "object" || candidate === null || Array.isArray(candidate)) {
      result.problems.push("an ack is not an object");
      result.reasons.push(REASON_INVALID);
      continue;
    }
    const ack = candidate as Record<string, unknown>;
    const replicaId = ack.replica_id;
    if (!meaningful(replicaId) || !membership.replicas.has(String(replicaId))) {
      result.problems.push(`ack names ${JSON.stringify(replicaId ?? null)}, which is not in this membership`);
      result.reasons.push(REASON_UNKNOWN_REPLICA);
      continue;
    }
    const id = String(replicaId);
    if (seen.has(id)) {
      result.problems.push(`replica ${JSON.stringify(id)} acked twice`);
      result.reasons.push(REASON_DUPLICATE_REPLICA);
      continue;
    }
    seen.add(id);
    const signature = obj(ack.signature);
    if (signature.alg !== ALG) {
      result.problems.push(`${id}: signature.alg is not ${ALG}`);
      result.reasons.push(REASON_INVALID);
      continue;
    }
    const expected = membership.replicas.get(id) as string;
    if (signature.key_id !== expected) {
      result.problems.push(
        `${id}: signature.key_id is ${JSON.stringify(signature.key_id ?? null)} and the membership pins ${JSON.stringify(expected)}`,
      );
      result.reasons.push(REASON_INVALID);
      continue;
    }
    const publicKey = keys[expected];
    if (publicKey === undefined) {
      result.problems.push(`${id}: no public key was supplied for ${expected}`);
      result.reasons.push(REASON_INVALID);
      continue;
    }
    if ("sha256:" + sha256Hex(publicKey) !== expected) {
      result.problems.push(`${id}: the supplied key is not the one the membership pins`);
      result.reasons.push(REASON_INVALID);
      continue;
    }
    if (typeof signature.value !== "string") {
      result.problems.push(`${id}: signature.value is absent`);
      result.reasons.push(REASON_INVALID);
      continue;
    }
    let verified = false;
    try {
      verified = signatureVerifies(ALG, publicKey, signature.value, statement);
    } catch {
      verified = false;
    }
    if (!verified) {
      result.problems.push(`${id}: signature does not verify over the statement`);
      result.reasons.push(REASON_INVALID);
      continue;
    }
    result.signers.push(id);
  }
  return result;
}

export function checkCommit(
  commit: unknown,
  membership: Membership,
  keys: Record<string, Uint8Array>,
): Checked {
  if (commit === undefined || commit === null) {
    const checked = emptyChecked();
    checked.reasons.push(REASON_MISSING);
    checked.problems.push("no commit proof was supplied");
    return checked;
  }
  if (typeof commit !== "object" || Array.isArray(commit)) {
    const checked = emptyChecked();
    checked.reasons.push(REASON_MALFORMED);
    checked.problems.push("the commit proof is not an object");
    return checked;
  }
  const result = emptyChecked();
  const source = commit as Record<string, unknown>;
  result.problems.push(...membership.problems);
  if (membership.problems.length > 0) result.reasons.push(REASON_WRONG_MEMBERSHIP);
  if (source.schema !== COMMIT) {
    result.problems.push(`schema is ${JSON.stringify(source.schema ?? null)}, expected ${JSON.stringify(COMMIT)}`);
    result.reasons.push(REASON_MALFORMED);
  }
  if (source.logical_verifier_id !== membership.logicalVerifierId) {
    result.problems.push(
      `logical_verifier_id is ${JSON.stringify(source.logical_verifier_id ?? null)} and this receiver recognises ${JSON.stringify(membership.logicalVerifierId)}`,
    );
    result.reasons.push(REASON_WRONG_VERIFIER);
  }
  if (source.membership_digest !== membership.digest) {
    result.problems.push(
      `membership_digest is ${JSON.stringify(source.membership_digest ?? null)} and the supplied membership hashes to ${JSON.stringify(membership.digest)}`,
    );
    result.reasons.push(REASON_WRONG_MEMBERSHIP);
  }
  const entry = obj(source.entry);
  if (Object.keys(entry).length === 0) {
    result.problems.push("entry is absent or not an object");
    result.reasons.push(REASON_MALFORMED);
    return result;
  }
  if (entry.schema !== ENTRY) {
    result.problems.push(`entry.schema is ${JSON.stringify(entry.schema ?? null)}, expected ${JSON.stringify(ENTRY)}`);
    result.reasons.push(REASON_MALFORMED);
  }
  if (entry.logical_verifier_id !== membership.logicalVerifierId) {
    result.problems.push("entry.logical_verifier_id differs from the commit's");
    result.reasons.push(REASON_WRONG_VERIFIER);
  }
  const epoch = count(entry.epoch);
  const sequence = count(entry.sequence);
  if (epoch === null || epoch < 1) {
    result.problems.push("entry.epoch must be a positive integer");
    result.reasons.push(REASON_MALFORMED);
  }
  if (sequence === null || sequence < 1) {
    result.problems.push("entry.sequence must be a positive integer");
    result.reasons.push(REASON_MALFORMED);
  }
  if (!KINDS.includes(String(entry.kind))) {
    result.problems.push(`entry.kind ${JSON.stringify(entry.kind ?? null)} is not one of ${JSON.stringify(KINDS)}`);
    result.reasons.push(REASON_MALFORMED);
  }
  if (!meaningful(entry.event_id)) {
    result.problems.push("entry.event_id is absent");
    result.reasons.push(REASON_MALFORMED);
  }
  for (const name of ["record_digest", "subject_digest"]) {
    if (!isDigest(entry[name])) {
      result.problems.push(`entry.${name} is not a sha256: digest`);
      result.reasons.push(REASON_MALFORMED);
    }
  }
  if (!isHex(entry.prev_hash, 64)) {
    result.problems.push("entry.prev_hash is not a hex digest");
    result.reasons.push(REASON_MALFORMED);
  }
  const computed = entry.schema === ENTRY ? entryDigest(entry) : null;
  if (computed !== null && source.entry_digest !== computed) {
    result.problems.push(
      `entry_digest is ${JSON.stringify(source.entry_digest ?? null)} and the entry hashes to ${JSON.stringify(computed)}`,
    );
    result.reasons.push(REASON_INVALID);
  }
  const root = source.root;
  const treeSize = count(source.tree_size);
  if (!isHex(root, 64)) {
    result.problems.push("root is not a hex digest");
    result.reasons.push(REASON_MALFORMED);
  }
  if (treeSize === null || treeSize < 1) {
    result.problems.push("tree_size must be a positive integer");
    result.reasons.push(REASON_MALFORMED);
  } else if (sequence !== null && treeSize < sequence) {
    result.problems.push(
      `tree_size ${treeSize} is smaller than the entry's position ${sequence}: the entry cannot be in the tree it names`,
    );
    result.reasons.push(REASON_INVALID);
  }
  const quorum = obj(source.quorum);
  if (count(quorum.required) !== membership.required || count(quorum.of) !== membership.total) {
    result.problems.push(
      `quorum is ${JSON.stringify(quorum)} and the membership states ${membership.required} of ${membership.total}`,
    );
    result.reasons.push(REASON_QUORUM);
  }
  if (
    computed !== null &&
    isHex(root, 64) &&
    treeSize !== null &&
    epoch !== null &&
    sequence !== null
  ) {
    const statement = commitStatement({
      logicalVerifierId: String(entry.logical_verifier_id ?? ""),
      membershipDigest: String(source.membership_digest ?? ""),
      epoch,
      sequence,
      eventId: String(entry.event_id ?? ""),
      entryDigestHex: computed,
      root: root as string,
      treeSize,
    });
    const acked = checkAcks(statement, source.acks, membership, keys);
    result.problems.push(...acked.problems);
    result.reasons.push(...acked.reasons);
    result.signers = acked.signers;
    if (acked.signers.length < membership.required) {
      result.problems.push(
        `${acked.signers.length} distinct replica signature(s) verify and the membership requires ${membership.required}`,
      );
      result.reasons.push(REASON_QUORUM);
    }
  }
  result.document = source;
  result.epoch = epoch;
  result.sequence = sequence;
  result.entryDigest = computed;
  result.root = typeof root === "string" ? root : null;
  result.treeSize = treeSize;
  result.ok = result.problems.length === 0;
  return result;
}

export function checkCheckpoint(
  checkpoint: unknown,
  membership: Membership,
  keys: Record<string, Uint8Array>,
): Checked {
  if (checkpoint === undefined || checkpoint === null) {
    const checked = emptyChecked();
    checked.reasons.push(REASON_MISSING);
    checked.problems.push("no checkpoint was supplied");
    return checked;
  }
  if (typeof checkpoint !== "object" || Array.isArray(checkpoint)) {
    const checked = emptyChecked();
    checked.reasons.push(REASON_MALFORMED);
    checked.problems.push("the checkpoint is not an object");
    return checked;
  }
  const source = checkpoint as Record<string, unknown>;
  const result = emptyChecked();
  result.document = source;
  if (source.schema !== CHECKPOINT) {
    result.problems.push(
      `schema is ${JSON.stringify(source.schema ?? null)}, expected ${JSON.stringify(CHECKPOINT)}`,
    );
    result.reasons.push(REASON_MALFORMED);
  }
  if (source.logical_verifier_id !== membership.logicalVerifierId) {
    result.problems.push("the checkpoint names another logical verifier");
    result.reasons.push(REASON_WRONG_VERIFIER);
  }
  if (source.membership_digest !== membership.digest) {
    result.problems.push("the checkpoint was signed under another membership");
    result.reasons.push(REASON_WRONG_MEMBERSHIP);
  }
  const epoch = count(source.epoch);
  const sequence = count(source.sequence);
  const treeSize = count(source.tree_size);
  if (epoch === null || epoch < 1) {
    result.problems.push("epoch must be a positive integer");
    result.reasons.push(REASON_MALFORMED);
  }
  if (sequence === null || sequence < 1) {
    result.problems.push("sequence must be a positive integer");
    result.reasons.push(REASON_MALFORMED);
  }
  if (!isHex(source.root, 64)) {
    result.problems.push("root is not a hex digest");
    result.reasons.push(REASON_MALFORMED);
  }
  if (treeSize === null || treeSize < 1) {
    result.problems.push("tree_size must be a positive integer");
    result.reasons.push(REASON_MALFORMED);
  } else if (sequence !== null && treeSize < sequence) {
    result.problems.push("tree_size is smaller than the checkpoint's sequence");
    result.reasons.push(REASON_INVALID);
  }
  if (result.problems.length > 0) return result;
  const acked = checkAcks(checkpointStatement(source), source.acks, membership, keys);
  result.problems.push(...acked.problems);
  result.reasons.push(...acked.reasons);
  result.signers = acked.signers;
  if (acked.signers.length < membership.required) {
    result.problems.push(
      `${acked.signers.length} distinct replica signature(s) verify and the membership requires ${membership.required}`,
    );
    result.reasons.push(REASON_QUORUM);
  }
  result.epoch = epoch;
  result.sequence = sequence;
  result.root = String(source.root);
  result.treeSize = treeSize;
  result.ok = result.problems.length === 0;
  return result;
}

export function checkAnchor(
  commit: Record<string, unknown>,
  checkpoint: Record<string, unknown>,
  checked: Checked,
): string[] {
  const anchor = obj(commit.anchor);
  if (Object.keys(anchor).length === 0) return [];
  if (!checked.ok) return ["an anchor was supplied and the checkpoint it cites does not verify"];
  const problems: string[] = [];
  if (anchor.checkpoint_digest !== checkpointDigest(checkpoint)) {
    problems.push("anchor.checkpoint_digest does not name the checkpoint in hand");
  }
  if (count(anchor.tree_size) !== count(checkpoint.tree_size)) {
    problems.push("anchor.tree_size differs from the checkpoint's");
  }
  if (anchor.root !== checkpoint.root) problems.push("anchor.root differs from the checkpoint's");
  const entry = obj(commit.entry);
  const sequence = count(entry.sequence);
  const digest = typeof commit.entry_digest === "string" ? commit.entry_digest : "";
  if (sequence === null || digest === "") {
    problems.push("the commit carries no usable position to check against the anchor");
    return problems;
  }
  const path = arr(anchor.path).map((item) => String(item));
  const ok = verifyInclusion(
    digest.slice(7),
    sequence - 1,
    count(checkpoint.tree_size) as number,
    path,
    String(checkpoint.root ?? ""),
  );
  if (!ok) problems.push("the inclusion path does not rebuild the checkpoint's root from this entry");
  return problems;
}

export interface Order {
  state: string;
  reason: string | null;
  basis: string;
  evidence: string[];
}

export function order(
  earlier: unknown,
  later: unknown,
  membership: Membership,
  keys: Record<string, Uint8Array>,
  checkpoint?: unknown,
): Order {
  const first = checkCommit(earlier, membership, keys);
  const second = checkCommit(later, membership, keys);
  const anchorCheckpoint =
    checkpoint === undefined || checkpoint === null ? null : checkCheckpoint(checkpoint, membership, keys);
  const evidence: string[] = [];
  if (first.sequence !== null && first.epoch !== null) evidence.push(`a=epoch${first.epoch}/seq${first.sequence}`);
  if (second.sequence !== null && second.epoch !== null) evidence.push(`b=epoch${second.epoch}/seq${second.sequence}`);

  if (!first.ok || !second.ok) {
    const reasons = [...new Set([...first.reasons, ...second.reasons])];
    return {
      state: ORDER_UNAVAILABLE,
      reason: reasons[0] ?? REASON_INVALID,
      basis: "the ordering evidence is not usable: " + [...first.problems, ...second.problems].join("; "),
      evidence: [...evidence, `reasons=${reasons.join(",")}`],
    };
  }
  if (anchorCheckpoint !== null && !anchorCheckpoint.ok) {
    return {
      state: ORDER_UNAVAILABLE,
      reason: REASON_CHECKPOINT,
      basis: "the checkpoint that should anchor these commits does not verify: " + why(anchorCheckpoint),
      evidence,
    };
  }
  const firstDocument = first.document as Record<string, unknown>;
  const secondDocument = second.document as Record<string, unknown>;
  if (firstDocument.logical_verifier_id !== secondDocument.logical_verifier_id) {
    return {
      state: ORDER_UNAVAILABLE,
      reason: REASON_WRONG_VERIFIER,
      basis:
        "the two events were committed by different logical verifiers, whose positions are not comparable: a verifier only orders its own history",
      evidence,
    };
  }
  if (anchorCheckpoint !== null) {
    const labels: Array<[string, Checked]> = [
      ["a", first],
      ["b", second],
    ];
    for (const [label, side] of labels) {
      const problems = checkAnchor(side.document as Record<string, unknown>, checkpoint as Record<string, unknown>, anchorCheckpoint);
      if (problems.length > 0) {
        return {
          state: ORDER_UNAVAILABLE,
          reason: REASON_ANCHOR,
          basis: `commit ${label} is not anchored in the checkpoint: ` + problems.join("; "),
          evidence,
        };
      }
      if (side.epoch === anchorCheckpoint.epoch && (side.treeSize as number) < (anchorCheckpoint.treeSize as number)) {
        evidence.push(`${label}_predates_checkpoint`);
      }
    }
  }
  if (first.epoch !== second.epoch) {
    return {
      state: ORDER_UNAVAILABLE,
      reason: REASON_CROSS_EPOCH,
      basis: `the events were committed in different epochs (${first.epoch} and ${second.epoch}); positions in different epochs are not comparable without a checkpoint that spans the boundary, and none was supplied`,
      evidence,
    };
  }
  if (first.sequence === second.sequence) {
    if (first.entryDigest === second.entryDigest) {
      return {
        state: ORDER_UNAVAILABLE,
        reason: REASON_SAME_EVENT,
        basis: "both sides name the same committed event, so no order between them exists",
        evidence,
      };
    }
    return {
      state: ORDER_CONFLICTING,
      reason: REASON_CONFLICTING,
      basis: `one position (epoch ${first.epoch}, sequence ${first.sequence}) carries two different entries with authentic quorum signatures; the log forked at that position`,
      evidence: [...evidence, `a=${first.entryDigest}`, `b=${second.entryDigest}`],
    };
  }
  if ((second.sequence as number) === (first.sequence as number) + 1) {
    const chained = obj(secondDocument.entry).prev_hash === (first.entryDigest as string).slice(7);
    if (!chained) {
      return {
        state: ORDER_UNAVAILABLE,
        reason: REASON_HISTORY,
        basis: `the two entries sit at adjacent positions ${first.sequence} and ${second.sequence} and the later one does not chain to the earlier: they belong to different histories with the same membership and epoch`,
        evidence: [
          ...evidence,
          `b.prev_hash=${JSON.stringify(obj(secondDocument.entry).prev_hash ?? null)}`,
          `a.entry_digest=${first.entryDigest}`,
        ],
      };
    }
  }
  if ((first.sequence as number) < (second.sequence as number)) {
    return {
      state: ORDER_BEFORE,
      reason: null,
      basis: `the log places a at epoch ${first.epoch} sequence ${first.sequence} and b at sequence ${second.sequence}, so a precedes b in the one order this verifier committed`,
      evidence,
    };
  }
  return {
    state: ORDER_AFTER,
    reason: null,
    basis: `the log places a at sequence ${first.sequence} and b at sequence ${second.sequence}, so a follows b: the decision was committed first`,
    evidence,
  };
}
