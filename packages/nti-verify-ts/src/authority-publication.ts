/**
 * Append-only publication evidence for authority-state statements.
 *
 * A signed authority-state statement can say what its author believed when it
 * was issued. It cannot prove that a later revocation was not published
 * somewhere else. This module verifies the narrower, checkable claim:
 *
 * - a pinned publication key signed a checkpoint over a log and tree head;
 * - the supplied entry list hashes to that head;
 * - a previous signed checkpoint is a prefix of the same entry list;
 * - a statement bound to the grant is present and timely.
 *
 * The previous checkpoint makes the supplied history append-only at the
 * checkpoint level. It is not a completeness proof: a publisher can sign two
 * inconsistent histories, and a snapshot cannot prove that no statement exists
 * outside it. Absence therefore remains not_established.
 */

import { canonicalBytes } from "./canonical.ts";
import { JsonNumber } from "./json-strict.ts";
import { merkleRoot, sha256Hex } from "./merkle.ts";

export const PUBLICATION_SCHEMA = "nti.authority-publication/1";
export const AUTHORITY_STATE_SCHEMA = "nti.authority-state/1";
export const MAX_PUBLICATION_ENTRIES = 4096;

export interface PublicationEvidence {
  supplied: boolean;
  verified: boolean;
  log_id: string | null;
  publisher_key_id: string | null;
  checkpoint_issued_at: string | null;
  tree_size: number | null;
  previous_tree_size: number | null;
  append_only: boolean;
  statement: StatementView | null;
  statement_issued_at: string | null;
  statement_revoked_at: string | null;
  reason: string;
  not_evidence: string[];
}

interface StatementView {
  document: Record<string, unknown>;
  issued_at: Date | null;
  revoked_at: Date | null;
  signer_key_id: string | null;
  authorizer_id: string | null;
}

const obj = (value: unknown): Record<string, unknown> =>
  value !== null && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {};
const text = (value: unknown): string | undefined => (typeof value === "string" ? value : undefined);
const numberOf = (value: unknown): number | undefined => {
  if (value instanceof JsonNumber) return value.value;
  if (typeof value === "number" && Number.isFinite(value)) return value;
  return undefined;
};
const parseInstant = (value: unknown): Date | null => {
  const raw = text(value);
  if (raw === undefined || !/(Z|[+-]\d{2}:\d{2})$/.test(raw)) return null;
  const parsed = new Date(raw);
  return Number.isNaN(parsed.getTime()) ? null : parsed;
};
const fmt = (moment: Date | null): string =>
  moment === null ? "unknown" : moment.toISOString().replace(".000Z", "Z");

function checkpointBody(checkpoint: Record<string, unknown>): Uint8Array {
  const body: Record<string, unknown> = {};
  for (const [name, value] of Object.entries(checkpoint)) if (name !== "signature") body[name] = value;
  return canonicalBytes(body as never);
}

function checkCheckpoint(
  checkpoint: unknown,
  options: {
    logId: string;
    key: Uint8Array;
    verifier: (alg: string, key: Uint8Array, sigHex: string, body: Uint8Array) => boolean;
    label: string;
    problems: string[];
  },
): boolean {
  const item = obj(checkpoint);
  if (Object.keys(item).length === 0) {
    options.problems.push(`${options.label} is not an object`);
    return false;
  }
  if (item.log_id !== options.logId) {
    options.problems.push(
      `${options.label} names log ${JSON.stringify(item.log_id ?? null)}, not the configured ${JSON.stringify(options.logId)}`,
    );
    return false;
  }
  const size = numberOf(item.tree_size);
  if (size === undefined || !Number.isInteger(size) || size <= 0) {
    options.problems.push(`${options.label}.tree_size is not a positive integer`);
    return false;
  }
  const root = text(item.root_hash);
  if (root === undefined || !/^[0-9a-fA-F]{64}$/.test(root)) {
    options.problems.push(`${options.label}.root_hash is not a 64-hex-character digest`);
    return false;
  }
  if (parseInstant(item.issued_at) === null) {
    options.problems.push(`${options.label}.issued_at is not a readable RFC 3339 instant`);
    return false;
  }
  const signature = obj(item.signature);
  if (Object.keys(signature).length === 0) {
    options.problems.push(`${options.label} carries no signature object`);
    return false;
  }
  if (signature.key_id !== "sha256:" + sha256Hex(options.key)) {
    options.problems.push(
      `${options.label} is signed under ${JSON.stringify(signature.key_id ?? null)}, not the key this receiver pinned`,
    );
    return false;
  }
  if (
    !options.verifier(
      text(signature.alg) ?? "",
      options.key,
      text(signature.value) ?? "",
      checkpointBody(item),
    )
  ) {
    options.problems.push(`${options.label} signature does not verify under the receiver's publication key`);
    return false;
  }
  return true;
}

function loadStatement(
  document: Record<string, unknown>,
  keys: Record<string, Uint8Array>,
  verifier: (alg: string, key: Uint8Array, sigHex: string, body: Uint8Array) => boolean,
): { state: StatementView | null; why: string } {
  if (document.schema !== AUTHORITY_STATE_SCHEMA) {
    return { state: null, why: `statement does not declare ${AUTHORITY_STATE_SCHEMA}` };
  }
  const signature = obj(document.signature);
  const keyId = text(signature.key_id);
  const key = keyId === undefined ? undefined : keys[keyId];
  if (key === undefined) {
    return { state: null, why: "no key was supplied for the statement's signer" };
  }
  const body: Record<string, unknown> = {};
  for (const [name, value] of Object.entries(document)) if (name !== "signature") body[name] = value;
  if (!verifier(text(signature.alg) ?? "", key, text(signature.value) ?? "", canonicalBytes(body as never))) {
    return { state: null, why: "statement signature does not verify" };
  }
  return {
    state: {
      document,
      issued_at: parseInstant(document.issued_at),
      revoked_at: parseInstant(document.revoked_at),
      signer_key_id: keyId ?? null,
      authorizer_id: text(document.authorizer_id) ?? null,
    },
    why: "",
  };
}

function bindsToGrant(state: StatementView, authority: Record<string, unknown>): boolean {
  const body: Record<string, unknown> = {};
  for (const [name, value] of Object.entries(state.document)) if (name !== "signature") body[name] = value;
  const bound = "sha256:" + sha256Hex(canonicalBytes(body as never));
  const reference = text(authority.revocation_ref);
  const named = text(state.document.authorization_id);
  const expected = text(authority.authorization_id);
  const byHash = reference !== undefined && bound === reference;
  const byName =
    named !== undefined &&
    named !== "" &&
    named === expected &&
    state.signer_key_id === text(authority.authorizer_key_id) &&
    (state.authorizer_id === null || state.authorizer_id === text(authority.authorizer_id));
  return byHash || byName;
}

export function verifyPublication(
  document: unknown,
  options: {
    logId?: string | null;
    key?: Uint8Array | null;
    keys?: Record<string, Uint8Array> | null;
    verifier: (alg: string, key: Uint8Array, sigHex: string, body: Uint8Array) => boolean;
    instant: Date | null;
    authority: Record<string, unknown> | null;
  },
): PublicationEvidence {
  const evidence: PublicationEvidence = {
    supplied: document !== undefined && document !== null,
    verified: false,
    log_id: null,
    publisher_key_id: null,
    checkpoint_issued_at: null,
    tree_size: null,
    previous_tree_size: null,
    append_only: false,
    statement: null,
    statement_issued_at: null,
    statement_revoked_at: null,
    reason: "no append-only publication evidence was supplied",
    not_evidence: [],
  };
  if (document === undefined || document === null) return evidence;
  const root = obj(document);
  if (Object.keys(root).length === 0) {
    evidence.reason = "publication evidence is not an object";
    return evidence;
  }
  if (root.schema !== PUBLICATION_SCHEMA) {
    evidence.reason = `publication declares schema ${JSON.stringify(root.schema ?? null)}, not ${PUBLICATION_SCHEMA}`;
    return evidence;
  }
  if (options.logId === undefined || options.logId === null || options.logId === "") {
    evidence.reason = "no publication log id was configured, so the record is self-asserted";
    return evidence;
  }
  evidence.log_id = options.logId;
  if (options.key === undefined || options.key === null) {
    evidence.reason = "no publication key was configured, so the checkpoint has no trust anchor";
    return evidence;
  }
  evidence.publisher_key_id = "sha256:" + sha256Hex(options.key);
  if (options.instant === null) {
    evidence.reason = "the evaluation instant is missing, so publication freshness cannot be checked";
    return evidence;
  }
  if (options.authority === null) {
    evidence.reason = "the receipt carries no grant for a published statement to bind to";
    return evidence;
  }

  const problems: string[] = [];
  const checkpoint = obj(root.checkpoint);
  if (
    !checkCheckpoint(checkpoint, {
      logId: options.logId,
      key: options.key,
      verifier: options.verifier,
      label: "checkpoint",
      problems,
    })
  ) {
    evidence.reason = problems.join("; ");
    return evidence;
  }
  const checkpointIssued = parseInstant(checkpoint.issued_at)!;
  evidence.checkpoint_issued_at = fmt(checkpointIssued);
  const treeSize = numberOf(checkpoint.tree_size)!;
  evidence.tree_size = treeSize;
  if (checkpointIssued.getTime() < options.instant.getTime()) {
    evidence.reason =
      `the checkpoint was issued at ${fmt(checkpointIssued)}, before the evaluation instant ` +
      `${fmt(options.instant)}: it cannot describe the present question`;
    return evidence;
  }
  if (treeSize > MAX_PUBLICATION_ENTRIES) {
    evidence.reason = `the publication has ${treeSize} entries, above the ${MAX_PUBLICATION_ENTRIES}-entry verifier limit`;
    return evidence;
  }
  const entries = Array.isArray(root.entries) ? root.entries : [];
  if (entries.length !== treeSize) {
    evidence.reason =
      "publication entries are not a complete list at the checkpoint's tree_size; a root cannot be recomputed from a subset";
    return evidence;
  }

  const leaves: string[] = [];
  const loaded: StatementView[] = [];
  for (let index = 0; index < entries.length; index += 1) {
    const entry = obj(entries[index]);
    const statement = obj(entry.statement);
    if (Object.keys(statement).length === 0) {
      evidence.not_evidence.push(`entry[${index}] carries no statement object`);
      evidence.reason = "publication contains an unreadable entry";
      return evidence;
    }
    const result = loadStatement(statement, options.keys ?? {}, options.verifier);
    if (result.state === null) {
      evidence.not_evidence.push(`entry[${index}] statement is not verified: ${result.why}`);
      evidence.reason = "publication contains an unverified statement";
      return evidence;
    }
    const body: Record<string, unknown> = {};
    for (const [name, value] of Object.entries(statement)) if (name !== "signature") body[name] = value;
    leaves.push(sha256Hex(canonicalBytes(body as never)));
    loaded.push(result.state);
  }

  const computedRoot = merkleRoot(leaves);
  if (computedRoot !== checkpoint.root_hash) {
    evidence.reason = `entry list hashes to ${computedRoot} and the checkpoint names ${String(checkpoint.root_hash)}`;
    return evidence;
  }

  const previous = obj(root.previous_checkpoint);
  if (Object.keys(previous).length === 0) {
    evidence.reason =
      "no previous signed checkpoint was supplied: the record cannot show that its history is append-only";
    return evidence;
  }
  const previousProblems: string[] = [];
  if (
    !checkCheckpoint(previous, {
      logId: options.logId,
      key: options.key,
      verifier: options.verifier,
      label: "previous_checkpoint",
      problems: previousProblems,
    })
  ) {
    evidence.reason = previousProblems.join("; ");
    return evidence;
  }
  const previousSize = numberOf(previous.tree_size)!;
  if (previousSize <= 0 || previousSize >= treeSize) {
    evidence.reason = "previous_checkpoint.tree_size is not a smaller positive size";
    return evidence;
  }
  const previousIssued = parseInstant(previous.issued_at)!;
  if (previousIssued.getTime() > checkpointIssued.getTime()) {
    evidence.reason = "previous_checkpoint was issued after the current checkpoint";
    return evidence;
  }
  if (merkleRoot(leaves.slice(0, previousSize)) !== previous.root_hash) {
    evidence.reason =
      "the first entries of the publication do not reproduce previous_checkpoint.root_hash: the supplied history is not append-only";
    return evidence;
  }
  evidence.previous_tree_size = previousSize;
  evidence.append_only = true;

  const candidates: StatementView[] = [];
  for (const state of loaded) {
    if (!bindsToGrant(state, options.authority)) continue;
    if (state.issued_at === null) {
      evidence.not_evidence.push("a bound publication statement carries no readable issued_at");
      continue;
    }
    if (state.issued_at.getTime() > checkpointIssued.getTime()) {
      evidence.not_evidence.push("a bound publication statement was issued after the checkpoint that contains it");
      continue;
    }
    if (state.issued_at.getTime() < options.instant.getTime()) {
      evidence.not_evidence.push(
        "a bound publication statement was issued before the evaluation instant: it cannot say what was true at that instant",
      );
      continue;
    }
    candidates.push(state);
  }
  if (candidates.length === 0) {
    evidence.verified = true;
    evidence.reason = "the append-only record contains no bound statement that is timely for this grant";
    return evidence;
  }
  candidates.sort((a, b) => a.issued_at!.getTime() - b.issued_at!.getTime());
  const latest = candidates[candidates.length - 1]!;
  const tied = candidates.filter((state) => state.issued_at!.getTime() === latest.issued_at!.getTime());
  const revoked = new Set(tied.map((state) => (state.revoked_at === null ? "no revocation" : fmt(state.revoked_at))));
  if (revoked.size > 1) {
    evidence.reason = "bound statements at the same issue instant disagree about revocation";
    return evidence;
  }
  evidence.statement = latest;
  evidence.statement_issued_at = fmt(latest.issued_at);
  evidence.statement_revoked_at = latest.revoked_at === null ? null : fmt(latest.revoked_at);
  evidence.verified = true;
  evidence.reason = "checkpoint signatures and the append-only prefix verify";
  return evidence;
}
