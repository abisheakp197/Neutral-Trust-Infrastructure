/**
 * What a receipt establishes about authorization, in TypeScript.
 *
 * This is a second implementation of the same normative rules the Python
 * verifier applies, written from the rule set rather than shared with it. The
 * two are supposed to disagree when one of them is wrong; a parity test that
 * compared a module against itself would prove nothing.
 *
 * The eight questions `/5` and `/6` ask, and the thirteen `/7` asks, are defined
 * in `docs/ietf/draft-abisheak-nti-receipts-01.md`.
 */

import { canonicalBytes, canonicalText } from "./canonical.ts";
import { JsonNumber } from "./json-strict.ts";
import { merkleRoot, sha256Hex } from "./merkle.ts";
import { signatureVerifies } from "./pqc.ts";

export const ESTABLISHED = "established";
export const CONTRADICTED = "contradicted";
export const NOT_ESTABLISHED = "not_established";
export const NOT_APPLICABLE = "not_applicable";

export type State =
  | typeof ESTABLISHED
  | typeof CONTRADICTED
  | typeof NOT_ESTABLISHED
  | typeof NOT_APPLICABLE;

export const DIMENSIONS = [
  "receipt_integrity",
  "signature_validity",
  "signer_identity",
  "authority_validity",
  "authorization_decision",
  "observed_execution_effect",
  "expected_effect_match",
  "evaluation_time_validity",
] as const;

export const DIMENSIONS_V7 = [
  "receipt_integrity",
  "signature_validity",
  "signer_identity",
  "authority_validity",
  "capability_validity",
  "delegation_validity",
  "revocation_status",
  "policy_compliance",
  "authorization_decision",
  "expected_effect_match",
  "observed_execution_effect",
  "evaluation_time_validity",
  "receiver_admission",
] as const;

export const PRE_DECISION_SCHEMAS = ["nti.receipt.pq/2", "nti.receipt.pq/3"];
export const POLICY_SIGNING = "authority-at-signing";
export const POLICY_EXECUTION = "authority-at-execution";
export const POLICY_ACCEPTANCE = "authority-at-acceptance";
export const POLICY_INSTANT = "authority-at-instant";
export const POLICIES = [POLICY_SIGNING, POLICY_EXECUTION, POLICY_ACCEPTANCE, POLICY_INSTANT];
export const INSTANT_SOURCES: Record<string, string> = {
  [POLICY_SIGNING]: "issued_at",
  [POLICY_EXECUTION]: "observed_status.recorded_at",
  [POLICY_ACCEPTANCE]: "acceptance.accepted_at",
};

export const AUTHORITY_SCHEMA = "nti.authority/2";
export const DELEGATION_SCHEMA = "nti.delegation/1";
export const KEYRING_SCHEMA = "nti.keyring/1";
export const POLICY_SCHEMA = "nti.policy/1";
export const ADMISSION_SCHEMA = "nti.admission/1";
export const AUTHORITY_STATE_SCHEMA = "nti.authority-state/1";
export const DEFAULT_MAX_DEPTH = 8;

const EXECUTED_CODES = ["executed", "active", "ok", "success", "allowed"];
const REFUSED_CODES = ["denied", "refused", "failed", "error"];

export interface Claim {
  state: State;
  basis: string;
  evidence: string[];
}

export interface Snapshot {
  document: Record<string, unknown>;
  revokedAt: Date | null;
  issuedAt: Date | null;
  verified: boolean;
  why: string;
}

export interface Inputs {
  integrity: string;
  signatureVerdict: string | null;
  keys: Record<string, Uint8Array>;
  verifier: (alg: string, key: Uint8Array, sigHex: string, body: Uint8Array) => boolean;
  policy?: string | null;
  evaluateAt?: string | null;
  snapshot?: Snapshot | null;
  policyDocument?: Record<string, unknown> | null;
  admission?: Record<string, unknown> | null;
  signerKeyId?: string | null;
  expectedPayloadHash?: string | null;
  maxDepth?: number;
}

export interface Report {
  authorized_execution: State;
  rule_set: string[];
  policy: string | null;
  instant: string | null;
  dimensions: Record<string, Claim>;
  admission?: unknown;
  time?: unknown;
  failures: string[];
  undecidable: string[];
  notes: string[];
}

const obj = (value: unknown): Record<string, unknown> =>
  value !== null && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {};
const text = (value: unknown): string | undefined => (typeof value === "string" ? value : undefined);
const show = (value: unknown): string => (value === undefined ? "null" : canonicalText(value as never));
/**
 * A JSON number, however the caller's parser handed it over.
 *
 * `parseStrict` keeps numbers as `JsonNumber` so no precision is lost on the
 * way in, and a comparison that used `typeof x === "number"` would silently
 * treat every parsed number as absent. That is the failure this helper exists
 * to prevent: "the constraint cannot be compared" is the wrong answer when the
 * action carries the number in a form this module did not unwrap.
 */
const numberOf = (value: unknown): number | undefined => {
  if (value instanceof JsonNumber) return value.value;
  if (typeof value === "number" && Number.isFinite(value)) return value;
  return undefined;
};

export function parseInstant(value: unknown): Date | null {
  const raw = text(value);
  if (raw === undefined) return null;
  if (!/(Z|[+-]\d{2}:\d{2})$/.test(raw)) return null;
  const parsed = new Date(raw);
  if (Number.isNaN(parsed.getTime())) return null;
  return parsed;
}

const fmt = (moment: Date | null): string =>
  moment === null ? "unknown" : moment.toISOString().replace(".000Z", "Z");

/** The content address of a block: everything but its signature and its own name. */
export function namedId(block: Record<string, unknown>, field: string): string {
  const body: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(block)) {
    if (key !== "signature" && key !== field) body[key] = value;
  }
  return "sha256:" + sha256Hex(canonicalBytes(body as never));
}

export function policyDigest(document: Record<string, unknown>): string {
  return "sha256:" + sha256Hex(canonicalBytes(document as never));
}

export function loadKeyring(document: unknown): {
  keys: Record<string, Uint8Array>;
  problems: string[];
} {
  const keys: Record<string, Uint8Array> = {};
  const problems: string[] = [];
  const root = obj(document);
  if (root.schema !== KEYRING_SCHEMA) {
    return { keys, problems: [`keyring does not declare schema ${KEYRING_SCHEMA}`] };
  }
  const entries = Array.isArray(root.keys) ? root.keys : [];
  entries.forEach((entry, index) => {
    const item = obj(entry);
    const id = text(item.key_id);
    const hex = text(item.public_key);
    if (id === undefined || hex === undefined) {
      problems.push(`keyring entry ${index} has no key_id or public_key`);
      return;
    }
    if (!/^[0-9a-fA-F]+$/.test(hex) || hex.length % 2 !== 0) {
      problems.push(`keyring entry ${index} public_key is not hex`);
      return;
    }
    const material = new Uint8Array(Buffer.from(hex, "hex"));
    const computed = "sha256:" + sha256Hex(material);
    if (computed !== id) {
      problems.push(`keyring entry ${index} is labelled ${id} and its key hashes to ${computed}`);
      return;
    }
    keys[id] = material;
  });
  return { keys, problems };
}

export function loadSnapshot(
  document: unknown,
  keys: Record<string, Uint8Array>,
  verifier: Inputs["verifier"],
): Snapshot {
  const root = obj(document);
  const snapshot: Snapshot = {
    document: root,
    revokedAt: parseInstant(root.revoked_at),
    issuedAt: parseInstant(root.issued_at),
    verified: false,
    why: "",
  };
  if (root.schema !== AUTHORITY_STATE_SCHEMA) {
    snapshot.why = `authority state declares schema ${show(root.schema)}, expected ${AUTHORITY_STATE_SCHEMA}`;
    return snapshot;
  }
  const signature = obj(root.signature);
  const key = keys[text(signature.key_id) ?? ""];
  if (key === undefined) {
    snapshot.why = "no key was supplied for the authority state's signer, so it is unverified";
    return snapshot;
  }
  const body: Record<string, unknown> = {};
  for (const [name, value] of Object.entries(root)) if (name !== "signature") body[name] = value;
  if (verifier(text(signature.alg) ?? "", key, text(signature.value) ?? "", canonicalBytes(body as never))) {
    snapshot.verified = true;
    snapshot.why = "signature verifies under the supplied key";
  } else {
    snapshot.why = "signature does not verify under the supplied key";
  }
  return snapshot;
}

// ---------------------------------------------------------------------------
// Scope algebra. The rule is the same one the Python module applies: every
// bound the parent carries must appear in the child, narrowed. Dropping a bound
// is widening, because the parent said "at most 5000" and the child would say
// "no limit".
// ---------------------------------------------------------------------------

function capabilitySet(value: unknown): Set<string> {
  const out = new Set<string>();
  if (typeof value === "string") out.add(value);
  else if (Array.isArray(value)) for (const item of value) if (typeof item === "string") out.add(item);
  return out;
}

function narrows(key: string, parent: unknown, child: unknown): { ok: boolean; why: string } {
  if (key === "capability" || key === "capabilities") {
    const outside = [...capabilitySet(child)].filter((name) => !capabilitySet(parent).has(name));
    return outside.length === 0
      ? { ok: true, why: "" }
      : { ok: false, why: `capability ${JSON.stringify(outside)} is not granted by the parent` };
  }
  if (key.endsWith("_max")) {
    const upper = numberOf(parent);
    const lower = numberOf(child);
    if (upper === undefined || lower === undefined) {
      return { ok: false, why: `${key} is not a number in both links` };
    }
    return lower > upper
      ? { ok: false, why: `${key} widens from ${upper} to ${lower}` }
      : { ok: true, why: "" };
  }
  if (key.endsWith("_min")) {
    const floor = numberOf(parent);
    const raised = numberOf(child);
    if (floor === undefined || raised === undefined) {
      return { ok: false, why: `${key} is not a number in both links` };
    }
    return raised < floor
      ? { ok: false, why: `${key} widens from ${floor} to ${raised}` }
      : { ok: true, why: "" };
  }
  if (key.endsWith("_one_of")) {
    const parentList = Array.isArray(parent) ? parent : [parent];
    const childList = Array.isArray(child) ? child : [child];
    const outside = childList.filter((item) => !parentList.includes(item));
    return outside.length === 0
      ? { ok: true, why: "" }
      : { ok: false, why: `${key} allows ${JSON.stringify(outside)}, which the parent does not` };
  }
  if (canonicalText(child as never) !== canonicalText(parent as never)) {
    return {
      ok: false,
      why: `${key} differs between links and this verifier knows no lattice for it, so equality is required`,
    };
  }
  return { ok: true, why: "" };
}

export function scopeCovers(parent: unknown, child: unknown): { ok: boolean; problems: string[] } {
  if (parent === null || typeof parent !== "object" || child === null || typeof child !== "object") {
    return { ok: false, problems: ["a scope is not an object, so one cannot be compared with the other"] };
  }
  const outer = obj(parent);
  const inner = obj(child);
  const problems: string[] = [];
  for (const [key, parentValue] of Object.entries(outer)) {
    if (!(key in inner)) {
      problems.push(`the child drops '${key}', which the parent bounded: dropping a bound widens the grant`);
      continue;
    }
    const verdict = narrows(key, parentValue, inner[key]);
    if (!verdict.ok) problems.push(verdict.why);
  }
  return { ok: problems.length === 0, problems };
}

export interface ScopeVerdict {
  state: State;
  reasons: string[];
  unevaluated: string[];
  evidence: string[];
}

export function scopeAdmits(
  scope: unknown,
  capabilityId: string | null,
  parameters: unknown,
): ScopeVerdict {
  const shape = obj(scope);
  if (Object.keys(shape).length === 0) {
    return {
      state: NOT_ESTABLISHED,
      reasons: ["the grant carries no scope, so it bounds nothing"],
      unevaluated: [],
      evidence: [],
    };
  }
  const violations: string[] = [];
  const unknowns: string[] = [];
  const evidence: string[] = [];
  const names =
    capabilitySet(shape.capability).size > 0
      ? capabilitySet(shape.capability)
      : capabilitySet(shape.capabilities);

  if (names.size === 0) {
    unknowns.push("the grant names no capability, so the action's capability is not bounded by it");
  } else if (capabilityId === null) {
    unknowns.push("the action names no capability_id, so the grant's capability cannot be compared");
  } else if (names.has(capabilityId)) {
    evidence.push(`capability ${capabilityId} is granted`);
  } else {
    violations.push(`the grant covers ${JSON.stringify([...names].sort())}, and the action asks for ${capabilityId}`);
  }

  const params = obj(parameters);
  for (const [key, value] of Object.entries(shape)) {
    if (key === "capability" || key === "capabilities") continue;
    let base: string | null = null;
    if (key.endsWith("_max")) base = key.slice(0, -4);
    else if (key.endsWith("_min")) base = key.slice(0, -4);
    else if (key.endsWith("_one_of")) base = key.slice(0, -7);
    if (base === null) {
      unknowns.push(`constraint '${key}' is not one this verifier evaluates`);
      continue;
    }
    if (!(base in params)) {
      unknowns.push(
        `the grant bounds '${base}' (${key}), and the action carries no parameters, so the constraint cannot be checked`,
      );
      continue;
    }
    const actual = params[base];
    if (key.endsWith("_one_of")) {
      const allowed = Array.isArray(value) ? value : [value];
      if (allowed.includes(actual)) evidence.push(`${base}=${show(actual)} is one of ${show(allowed)}`);
      else violations.push(`the grant allows ${base} to be one of ${show(allowed)}; the action used ${show(actual)}`);
      continue;
    }
    const actualNumber = numberOf(actual);
    const boundNumber = numberOf(value);
    if (actualNumber === undefined) {
      unknowns.push(`${base} in the action is not a number, so ${key} cannot be compared`);
      continue;
    }
    if (boundNumber === undefined) {
      unknowns.push(`${key} is not a number in the grant`);
      continue;
    }
    if (key.endsWith("_max")) {
      if (actualNumber <= boundNumber) evidence.push(`${base}=${actualNumber} is at most ${boundNumber}`);
      else violations.push(`the grant allows ${base} at most ${boundNumber}; the action used ${actualNumber}`);
    } else if (actualNumber >= boundNumber) {
      evidence.push(`${base}=${actualNumber} is at least ${boundNumber}`);
    } else {
      violations.push(`the grant requires ${base} at least ${boundNumber}; the action used ${actualNumber}`);
    }
  }
  if (violations.length > 0) return { state: CONTRADICTED, reasons: violations, unevaluated: unknowns, evidence };
  if (unknowns.length > 0) return { state: NOT_ESTABLISHED, reasons: unknowns, unevaluated: unknowns, evidence };
  return { state: ESTABLISHED, reasons: [], unevaluated: [], evidence };
}

export interface ChainVerdict {
  state: State;
  reasons: string[];
  evidence: string[];
  terminalSubject: string | null;
  terminalScope: Record<string, unknown> | null;
}

export function verifyChain(
  authority: Record<string, unknown>,
  delegation: unknown,
  options: {
    verifier: Inputs["verifier"];
    keys: Record<string, Uint8Array>;
    instant: Date | null;
    actor: string | null;
    maxDepth: number;
  },
): ChainVerdict {
  const empty = (state: State, reasons: string[]): ChainVerdict => ({
    state,
    reasons,
    evidence: [],
    terminalSubject: null,
    terminalScope: obj(authority.scope),
  });
  if (!Array.isArray(delegation)) {
    return empty(NOT_ESTABLISHED, ["the receipt carries no delegation array"]);
  }
  const subject = text(authority.subject_id);
  if (subject === undefined || subject === "") {
    return empty(NOT_ESTABLISHED, [
      "the authority names no subject_id: it says who granted it and not who received it, so no chain can be anchored at its foot",
    ]);
  }
  if (delegation.length > options.maxDepth) {
    return empty(CONTRADICTED, [
      `the chain has ${delegation.length} links and the limit is ${options.maxDepth}`,
    ]);
  }

  const evidence: string[] = [];
  const failures: string[] = [];
  const gaps: string[] = [];
  let parentScope: unknown = authority.scope;
  let parentExpiry = parseInstant(authority.expires_at);
  let expectedIssuer: string = subject;
  let expectedParent: string | null = text(authority.authorization_id) ?? null;
  const seen = new Set<string>([subject]);

  for (let index = 0; index < delegation.length; index += 1) {
    const where = `delegation[${index}]`;
    const link = obj(delegation[index]);
    if (Object.keys(link).length === 0) {
      failures.push(`${where} is not an object`);
      break;
    }
    if (link.schema !== DELEGATION_SCHEMA) {
      gaps.push(`${where} declares schema ${show(link.schema)}, not ${DELEGATION_SCHEMA}`);
      continue;
    }
    if (text(link.issuer_id) !== expectedIssuer) {
      failures.push(
        `${where} is issued by ${show(link.issuer_id)} and the link above it delegated to ${JSON.stringify(expectedIssuer)}: the chain is not continuous`,
      );
      break;
    }
    if (expectedParent !== null && link.parent_authorization_id !== expectedParent) {
      failures.push(
        `${where} names parent ${show(link.parent_authorization_id)} and the grant above it is ${JSON.stringify(expectedParent)}: the link is bound to a different parent`,
      );
      break;
    }
    const linkSubject = text(link.subject_id);
    if (linkSubject === undefined || linkSubject === "") {
      gaps.push(`${where} names no subject_id`);
      continue;
    }
    if (seen.has(linkSubject)) {
      failures.push(
        `${where} delegates back to ${JSON.stringify(linkSubject)}, which already appears above it: the chain contains a cycle`,
      );
      break;
    }
    const keyId = text(link.issuer_key_id);
    const key = keyId === undefined ? undefined : options.keys[keyId];
    const signature = obj(link.signature);
    if (key === undefined) {
      gaps.push(
        `${where} is signed by ${show(keyId)}, and the receiver has supplied no key under that id`,
      );
    } else {
      const body: Record<string, unknown> = {};
      for (const [name, value] of Object.entries(link)) if (name !== "signature") body[name] = value;
      if (!options.verifier(text(signature.alg) ?? "", key, text(signature.value) ?? "", canonicalBytes(body as never))) {
        failures.push(`${where} does not verify under ${JSON.stringify(keyId)}`);
        break;
      }
      evidence.push(`${where}: signature verifies under ${keyId}`);
    }
    const attenuation = scopeCovers(parentScope, link.scope);
    if (!attenuation.ok) {
      for (const problem of attenuation.problems) failures.push(`${where}: ${problem}`);
      break;
    }
    evidence.push(`${where}: scope narrows the grant above it`);

    const linkExpiry = parseInstant(link.expires_at);
    if (parentExpiry !== null && (linkExpiry === null || linkExpiry.getTime() > parentExpiry.getTime())) {
      failures.push(
        `${where} expires at ${fmt(linkExpiry)} and the grant above it expires at ${fmt(parentExpiry)}: a delegation may not outlive its parent`,
      );
      break;
    }
    if (options.instant !== null) {
      const start = parseInstant(link.issued_at);
      if (start === null || linkExpiry === null) {
        gaps.push(`${where} has no readable validity window`);
      } else if (
        options.instant.getTime() < start.getTime() ||
        options.instant.getTime() > linkExpiry.getTime()
      ) {
        failures.push(
          `${where} is valid ${fmt(start)}..${fmt(linkExpiry)} and the evaluation instant is ${fmt(options.instant)}`,
        );
        break;
      }
    }
    seen.add(linkSubject);
    expectedIssuer = linkSubject;
    expectedParent = namedId(link, "delegation_id");
    parentScope = link.scope;
    parentExpiry = linkExpiry;
  }

  if (failures.length > 0) {
    return {
      state: CONTRADICTED,
      reasons: failures,
      evidence,
      terminalSubject: expectedIssuer,
      terminalScope: obj(parentScope),
    };
  }
  if (options.actor !== null && expectedIssuer !== options.actor) {
    return {
      state: CONTRADICTED,
      reasons: [
        `the chain ends at ${JSON.stringify(expectedIssuer)} and the action was taken by ${JSON.stringify(options.actor)}: the authority did not reach the principal that acted`,
      ],
      evidence,
      terminalSubject: expectedIssuer,
      terminalScope: obj(parentScope),
    };
  }
  if (gaps.length > 0) {
    return {
      state: NOT_ESTABLISHED,
      reasons: gaps,
      evidence,
      terminalSubject: expectedIssuer,
      terminalScope: obj(parentScope),
    };
  }
  evidence.unshift(`chain of ${delegation.length} link(s) ends at ${JSON.stringify(expectedIssuer)}`);
  return {
    state: ESTABLISHED,
    reasons: [],
    evidence,
    terminalSubject: expectedIssuer,
    terminalScope: obj(parentScope),
  };
}

export function leavesV4(receipt: Record<string, unknown>): string[] {
  return [
    sha256Hex(canonicalBytes(receipt.action as never)),
    sha256Hex(canonicalBytes({ decision: receipt.decision } as never)),
    sha256Hex(canonicalBytes(receipt.observed_status as never)),
    sha256Hex(canonicalBytes({ receipt_id: receipt.receipt_id, issued_at: receipt.issued_at } as never)),
  ];
}

export function leavesV5(receipt: Record<string, unknown>): string[] {
  return [...leavesV4(receipt), sha256Hex(canonicalBytes(receipt.authority as never))];
}

export function leavesV7(receipt: Record<string, unknown>): string[] {
  return [
    ...leavesV4(receipt),
    sha256Hex(canonicalBytes(receipt.authority as never)),
    sha256Hex(canonicalBytes({ delegation: receipt.delegation } as never)),
  ];
}

export function rootFor(schema: string, receipt: Record<string, unknown>): string {
  if (schema === "nti.receipt.pq/7") return merkleRoot(leavesV7(receipt));
  if (schema === "nti.receipt.pq/5" || schema === "nti.receipt.pq/6") return merkleRoot(leavesV5(receipt));
  return merkleRoot(leavesV4(receipt));
}


// ---------------------------------------------------------------------------
// The evaluator.
// ---------------------------------------------------------------------------

function resolveInstant(
  receipt: Record<string, unknown>,
  policyName: string | null,
  explicit: string | null,
): { instant: Date | null; why: string | null; source: string } {
  if (explicit !== null) {
    const parsed = parseInstant(explicit);
    return parsed === null
      ? {
          instant: null,
          why: `--evaluate-at ${JSON.stringify(explicit)} is not an RFC 3339 instant with an offset`,
          source: "--evaluate-at",
        }
      : { instant: parsed, why: null, source: "--evaluate-at" };
  }
  const name = policyName ?? POLICY_SIGNING;
  if (name === POLICY_INSTANT) {
    return {
      instant: null,
      why: "authority-at-instant needs an explicit instant: pass --evaluate-at",
      source: "none",
    };
  }
  const source = INSTANT_SOURCES[name];
  if (source === undefined) {
    return {
      instant: null,
      why: `policy ${JSON.stringify(name)} is not one this verifier implements`,
      source: "none",
    };
  }
  let node: unknown = receipt;
  for (const part of source.split(".")) node = obj(node)[part];
  const parsed = parseInstant(node);
  if (parsed === null) {
    return {
      instant: null,
      why:
        `the policy evaluates authority at ${name} (${source}), and the receipt carries no ` +
        "readable instant there: the instant is missing, not now and not the issuance time",
      source,
    };
  }
  return { instant: parsed, why: null, source };
}

export function evaluate(receipt: Record<string, unknown>, inputs: Inputs): Report {
  const schema = text(receipt.schema);
  const v7 = schema === "nti.receipt.pq/7";
  const report: Report = {
    authorized_execution: NOT_ESTABLISHED,
    rule_set: [...(v7 ? DIMENSIONS_V7 : DIMENSIONS)],
    policy: inputs.policy ?? null,
    instant: null,
    dimensions: {},
    failures: [],
    undecidable: [],
    notes: [],
  };
  const set = (name: string, state: State, basis: string, evidence: string[] = []): void => {
    report.dimensions[name] = { state, basis, evidence };
  };
  const sig = obj(receipt.signature);

  set(
    "receipt_integrity",
    inputs.integrity === "PASS"
      ? ESTABLISHED
      : inputs.integrity === "FAIL"
        ? CONTRADICTED
        : NOT_ESTABLISHED,
    `integrity layer answered ${inputs.integrity}`,
  );
  if (inputs.signatureVerdict === null) {
    set(
      "signature_validity",
      NOT_ESTABLISHED,
      "the signature was not checked: an earlier rule refused the receipt first, so the bytes were never put to the key",
      [`alg=${show(sig.alg)}`, `integrity=${inputs.integrity}`],
    );
  } else {
    set(
      "signature_validity",
      inputs.signatureVerdict === "PASS"
        ? ESTABLISHED
        : inputs.signatureVerdict === "FAIL"
          ? CONTRADICTED
          : NOT_ESTABLISHED,
      `signature layer answered ${inputs.signatureVerdict} under alg ${show(sig.alg)}`,
      [`alg=${show(sig.alg)}`],
    );
  }
  if (inputs.signerKeyId !== undefined && inputs.signerKeyId !== null) {
    const actual = text(sig.key_id) ?? text(receipt.signing_key_id) ?? null;
    if (actual === inputs.signerKeyId) {
      set("signer_identity", ESTABLISHED, "the signing key is the one the caller expected", [
        `key_id=${actual}`,
      ]);
    } else {
      set("signer_identity", CONTRADICTED, "the signing key is not the one the caller expected", [
        `expected=${inputs.signerKeyId}`,
        `actual=${show(actual)}`,
      ]);
      report.failures.push(`signing key id is ${show(actual)}, caller expected ${inputs.signerKeyId}`);
    }
  } else {
    set(
      "signer_identity",
      NOT_ESTABLISHED,
      "no expected signer key id was supplied, and the receipt's own key id is a claim by the signer rather than an identity binding",
    );
  }

  if (schema !== undefined && PRE_DECISION_SCHEMAS.includes(schema)) {
    for (const name of [
      "authority_validity",
      "authorization_decision",
      "observed_execution_effect",
      "expected_effect_match",
      "evaluation_time_validity",
    ]) {
      set(
        name,
        NOT_APPLICABLE,
        `schema '${schema}' predates the decision, status and authority shape this dimension reads, so the dimension is not part of its rule set`,
      );
    }
    return finish(report);
  }

  const authority = obj(receipt.authority);
  const authorityPresent = receipt.authority !== undefined && receipt.authority !== null;
  const action = obj(receipt.action);
  const issuerPolicy = obj(authority.policy);
  const issuerName = text(issuerPolicy.evaluate_authority_at);

  let policyName: string;
  let policySource: string;
  if (inputs.policy !== undefined && inputs.policy !== null) {
    policyName = inputs.policy;
    policySource = "caller";
  } else if (issuerName !== undefined && POLICIES.includes(issuerName)) {
    policyName = issuerName;
    policySource = "issuer";
  } else if (inputs.policyDocument) {
    policyName = text(obj(inputs.policyDocument).evaluate_authority_at) ?? POLICY_SIGNING;
    policySource = "receiver";
  } else {
    policyName = POLICY_SIGNING;
    policySource = "default";
  }
  report.policy = policyName;

  let resolved = resolveInstant(receipt, policyName, inputs.evaluateAt ?? null);
  report.instant = resolved.instant === null ? null : fmt(resolved.instant);

  const buildTime = (): unknown => {
    const status = obj(receipt.observed_status);
    const acceptance = obj(receipt.acceptance);
    const snapshot = inputs.snapshot ?? null;
    const present: Record<string, unknown> = {
      "receipt.issued_at": receipt.issued_at ?? null,
      "observed_status.recorded_at": status.recorded_at ?? null,
      "acceptance.accepted_at": acceptance.accepted_at ?? null,
      "authority.authorized_at": authority.authorized_at ?? null,
      "authority.expires_at": authority.expires_at ?? null,
      "observed_status.revoked_at": status.revoked_at ?? null,
      "authority_state.issued_at": snapshot ? (snapshot.document.issued_at ?? null) : null,
      "authority_state.revoked_at": snapshot ? (snapshot.document.revoked_at ?? null) : null,
    };
    return {
      policy: policyName,
      policy_source: policySource,
      instant: resolved.instant === null ? null : fmt(resolved.instant),
      instant_source: resolved.source,
      present,
      absent: Object.entries(present)
        .filter(([, value]) => value === null)
        .map(([name]) => name),
      verification_time_used: false,
    };
  };
  report.time = buildTime();

  const authorityWindow = (): void => {
    if (!authorityPresent || Object.keys(authority).length === 0) {
      set(
        "authority_validity",
        NOT_ESTABLISHED,
        "the receipt carries no authority object: nothing states who authorised the effect",
      );
      return;
    }
    if (v7 && authority.schema !== AUTHORITY_SCHEMA) {
      set(
        "authority_validity",
        CONTRADICTED,
        `the grant declares schema ${show(authority.schema)}, and nti.receipt.pq/7 admits ${AUTHORITY_SCHEMA}: the document breaks the rule set it names`,
        [`schema=${show(authority.schema)}`],
      );
      report.failures.push(`authority schema is ${show(authority.schema)}, not ${AUTHORITY_SCHEMA}`);
      return;
    }
    const computed = namedId(authority, "authorization_id");
    if (authority.authorization_id !== computed) {
      set("authority_validity", CONTRADICTED, "the grant's identifier does not match its content", [
        `authorization_id=${show(authority.authorization_id)}`,
        `recomputed=${computed}`,
      ]);
      report.failures.push(
        `authority.authorization_id is ${show(authority.authorization_id)}, content hashes to ${computed}`,
      );
      return;
    }
    const keyId = text(authority.authorizer_key_id);
    const key = keyId === undefined ? undefined : inputs.keys[keyId];
    const signature = obj(authority.signature);
    // A missing key leaves the signature unchecked. It does not stop the window
    // check below: the window is read from the same block, so a grant that
    // expired before its instant contradicts itself whether or not anyone holds
    // the key. Returning here would report "unchecked" for a document that
    // proves its own failure.
    const unchecked = "";
    if (key === undefined) {
      set(
        "authority_validity",
        NOT_ESTABLISHED,
        "the receiver supplied no key under the id the grant names, so the grant's own signature was not checked",
        [`authorizer_key_id=${show(keyId)}`],
      );
      if (v7) {
        report.undecidable.push(
          `authority is signed by ${show(keyId)} and no key under that id was supplied`,
        );
      }
    }
    if (key !== undefined) {
      const body: Record<string, unknown> = {};
      for (const [name, value] of Object.entries(authority)) if (name !== "signature") body[name] = value;
      if (!inputs.verifier(text(signature.alg) ?? "", key, text(signature.value) ?? "", canonicalBytes(body as never))) {
        set("authority_validity", CONTRADICTED, "the grant's signature does not verify under the key it names", [
          `alg=${show(signature.alg)}`,
          `authorizer_key_id=${keyId}`,
        ]);
        report.failures.push(`authority signature does not verify under ${keyId}`);
        return;
      }
    }
    if (v7 && (text(authority.subject_id) ?? "") === "") {
      set(
        "authority_validity",
        NOT_ESTABLISHED,
        "the grant names no subject_id: a receiver cannot tell who it was granted to",
        [`authorizer_id=${show(authority.authorizer_id)}`],
      );
      return;
    }
    if (resolved.instant === null) {
      if (key !== undefined) {
        set(
          "authority_validity",
          NOT_ESTABLISHED,
          "the grant's signature verifies, and its validity window cannot be read without an evaluation instant",
          [`authorizer_key_id=${keyId}`],
        );
      }
      return;
    }
    const start = parseInstant(authority.authorized_at);
    const expiry = parseInstant(authority.expires_at);
    if (start === null || expiry === null) {
      set("authority_validity", NOT_ESTABLISHED, "the grant carries no readable validity window");
      report.undecidable.push("authority authorized_at/expires_at is not a readable RFC 3339 instant");
      return;
    }
    if (resolved.instant.getTime() < start.getTime()) {
      set(
        "authority_validity",
        CONTRADICTED,
        "the grant did not exist yet at the instant it is evaluated at" + unchecked,
        [`authorized_at=${fmt(start)}`, `instant=${fmt(resolved.instant)}`],
      );
      report.failures.push(
        `authority was granted at ${fmt(start)}, after the instant ${fmt(resolved.instant)}`,
      );
      return;
    }
    if (resolved.instant.getTime() > expiry.getTime()) {
      set(
        "authority_validity",
        CONTRADICTED,
        "the grant had expired before the instant it is evaluated at" + unchecked,
        [`expires_at=${fmt(expiry)}`, `instant=${fmt(resolved.instant)}`],
      );
      report.failures.push(
        `authority expired at ${fmt(expiry)}, before the instant ${fmt(resolved.instant)}`,
      );
      return;
    }
    if (key === undefined) {
      set(
        "authority_validity",
        NOT_ESTABLISHED,
        "the grant's window contains the instant, and its signature was never checked because the receiver holds no key under the id it names",
        [`authorizer_key_id=${keyId}`, `window ${fmt(start)}..${fmt(expiry)} contains ${fmt(resolved.instant)}`],
      );
      return;
    }
    set(
      "authority_validity",
      ESTABLISHED,
      v7
        ? "the grant's signature verifies under the key it names, its window contains the instant, and it names both who granted it and who received it"
        : "the grant's signature verifies under the key it names, and its window contains the instant",
      [
        `authorizer_key_id=${keyId}`,
        `window ${fmt(start)}..${fmt(expiry)} contains ${fmt(resolved.instant)}`,
      ],
    );
  };
  authorityWindow();
  const authorityState = report.dimensions.authority_validity?.state;

  let scopeVerdict: ScopeVerdict = {
    state: NOT_ESTABLISHED,
    reasons: [],
    unevaluated: [],
    evidence: [],
  };

  if (v7) {
    const chain = verifyChain(authority, receipt.delegation, {
      verifier: inputs.verifier,
      keys: inputs.keys,
      instant: resolved.instant,
      actor: text(action.actor) ?? null,
      maxDepth: inputs.maxDepth && inputs.maxDepth > 0 ? inputs.maxDepth : DEFAULT_MAX_DEPTH,
    });
    if (chain.state === ESTABLISHED) {
      set(
        "delegation_validity",
        ESTABLISHED,
        "every link is signed by a key the receiver configured, narrows the link above it, does not outlive it, and the chain ends at the principal that acted (" +
          show(chain.terminalSubject) +
          ")",
        chain.evidence,
      );
    } else {
      set(
        "delegation_validity",
        chain.state,
        chain.reasons.join("; ") || "the chain does not hold together",
        chain.evidence,
      );
      if (chain.state === CONTRADICTED) report.failures.push(...chain.reasons);
      else report.undecidable.push(...chain.reasons);
    }

    const effective = chain.state === ESTABLISHED ? chain.terminalScope : obj(authority.scope);
    const parameters = action.parameters;
    const payload = text(action.payload_hash);
    let parametersMatch = true;
    if (parameters !== null && parameters !== undefined && typeof parameters === "object") {
      const computed = sha256Hex(canonicalBytes(parameters as never));
      if (payload !== computed) {
        parametersMatch = false;
        set(
          "capability_validity",
          CONTRADICTED,
          "the action's parameters do not hash to the payload the receipt binds",
          [`payload_hash=${show(payload)}`, `parameters hash to ${computed}`],
        );
        report.failures.push(
          `action.payload_hash is ${show(payload)} and action.parameters hash to ${computed}: the receipt commits to an effect it does not carry`,
        );
      }
    }
    if (parametersMatch) {
      scopeVerdict = scopeAdmits(effective, text(action.capability_id) ?? null, parameters);
      set(
        "capability_validity",
        scopeVerdict.state,
        scopeVerdict.state === ESTABLISHED
          ? "the grant's scope covers the capability and every parameter the action reports"
          : scopeVerdict.reasons.join("; "),
        scopeVerdict.evidence,
      );
      if (scopeVerdict.state === CONTRADICTED) report.failures.push(...scopeVerdict.reasons);
      else if (scopeVerdict.state === NOT_ESTABLISHED) report.undecidable.push(...scopeVerdict.reasons);
    }

    const reference = text(authority.revocation_ref);
    const snapshot = inputs.snapshot ?? null;
    if (reference === undefined || reference === "") {
      set(
        "revocation_status",
        NOT_ESTABLISHED,
        "the grant names no revocation_ref, so no signed statement can be bound to it",
      );
    } else if (snapshot === null) {
      set(
        "revocation_status",
        NOT_ESTABLISHED,
        "no signed authority-state statement was supplied, so the receiver has nothing to read that the issuer did not write",
        [`revocation_ref=${reference}`],
      );
      report.undecidable.push("no authority-state statement was supplied for the revocation question");
    } else if (!snapshot.verified) {
      set(
        "revocation_status",
        NOT_ESTABLISHED,
        `the authority-state statement is not verified: ${snapshot.why}`,
        [`revocation_ref=${reference}`],
      );
      report.undecidable.push(`authority-state statement is unverified: ${snapshot.why}`);
    } else {
      const body: Record<string, unknown> = {};
      for (const [name, value] of Object.entries(snapshot.document)) {
        if (name !== "signature") body[name] = value;
      }
      const bound = "sha256:" + sha256Hex(canonicalBytes(body as never));
      if (bound !== reference) {
        set(
          "revocation_status",
          CONTRADICTED,
          "the authority-state statement is not the one the grant names",
          [`revocation_ref=${reference}`, `supplied=${bound}`],
        );
        report.failures.push(
          `authority.revocation_ref is ${reference} and the supplied statement hashes to ${bound}`,
        );
      } else if (resolved.instant === null) {
        set(
          "revocation_status",
          NOT_ESTABLISHED,
          "the statement verifies and is bound, and there is no instant to read its revocation against",
          [`revocation_ref=${reference}`],
        );
      } else if (snapshot.issuedAt === null) {
        set(
          "revocation_status",
          NOT_ESTABLISHED,
          "the statement carries no readable issued_at, so what it could have known cannot be told",
          [`revocation_ref=${reference}`],
        );
      } else if (snapshot.issuedAt.getTime() < resolved.instant.getTime()) {
        set(
          "revocation_status",
          NOT_ESTABLISHED,
          `the statement was issued at ${fmt(snapshot.issuedAt)}, before the instant it is read against (${fmt(resolved.instant)}): it cannot say what was true at that instant`,
          [`revocation_ref=${reference}`],
        );
      } else if (snapshot.revokedAt === null) {
        set(
          "revocation_status",
          ESTABLISHED,
          `a statement signed by the authority, issued at ${fmt(snapshot.issuedAt)} and named by the grant, records no revocation`,
          [`revocation_ref=${reference}`, `authority_state.issued_at=${fmt(snapshot.issuedAt)}`],
        );
      } else if (snapshot.revokedAt.getTime() <= resolved.instant.getTime()) {
        set(
          "revocation_status",
          CONTRADICTED,
          `the grant was withdrawn at ${fmt(snapshot.revokedAt)}, at or before the instant ${fmt(resolved.instant)}`,
          [`revocation_ref=${reference}`, `revoked_at=${fmt(snapshot.revokedAt)}`],
        );
        report.failures.push(
          `authority was revoked at ${fmt(snapshot.revokedAt)}, before the instant ${fmt(resolved.instant)}`,
        );
      } else {
        set(
          "revocation_status",
          ESTABLISHED,
          `the withdrawal at ${fmt(snapshot.revokedAt)} follows the instant ${fmt(resolved.instant)}: the grant was live when it was read`,
          [`revocation_ref=${reference}`, `revoked_at=${fmt(snapshot.revokedAt)}`],
        );
      }
    }

    const applied = inputs.policyDocument ?? null;
    if (Object.keys(issuerPolicy).length === 0) {
      set(
        "policy_compliance",
        NOT_ESTABLISHED,
        "the grant names no policy: the rule the decision was taken under is not in the evidence",
      );
    } else if (issuerName === undefined || !POLICIES.includes(issuerName)) {
      set(
        "policy_compliance",
        NOT_ESTABLISHED,
        `the grant names no readable evaluate_authority_at (${show(issuerName)}), so the rule it applied cannot be read`,
        [`policy_id=${show(issuerPolicy.policy_id)}`],
      );
    } else if (applied === null) {
      set(
        "policy_compliance",
        NOT_ESTABLISHED,
        `the receipt names policy ${show(issuerPolicy.policy_id)} at ${show(issuerPolicy.digest)}, and the receiver holds no copy of that document, so its requirements cannot be checked`,
        [`policy.digest=${show(issuerPolicy.digest)}`],
      );
    } else {
      const computed = policyDigest(applied);
      if (issuerPolicy.digest !== computed) {
        set(
          "policy_compliance",
          CONTRADICTED,
          "the policy the receipt names and the policy the receiver holds are different documents",
          [`named=${show(issuerPolicy.digest)}`, `held=${computed}`],
        );
        report.failures.push(
          `receipt names policy ${show(issuerPolicy.digest)} and the supplied policy hashes to ${computed}`,
        );
      } else {
        const problems: string[] = [];
        const gaps: string[] = [];
        const appliedName = text(applied.evaluate_authority_at) ?? issuerName;
        if (!POLICIES.includes(appliedName)) {
          gaps.push(`the policy names no readable evaluate_authority_at (${show(appliedName)})`);
        }
        if (
          applied.require_delegation_attestation === true &&
          !(Array.isArray(receipt.delegation) && receipt.delegation.length > 0)
        ) {
          problems.push(
            "the policy requires a delegation attestation and the receipt carries no chain",
          );
        }
        if (
          typeof applied.max_delegation_depth === "number" &&
          Array.isArray(receipt.delegation) &&
          receipt.delegation.length > applied.max_delegation_depth
        ) {
          problems.push(
            `the policy allows ${applied.max_delegation_depth} delegation link(s) and the receipt carries ${receipt.delegation.length}`,
          );
        }
        if (applied.require_revocation_evidence === true && typeof authority.revocation_ref !== "string") {
          problems.push(
            "the policy requires revocation evidence and the grant names no revocation_ref",
          );
        }
        if (applied.unknown_scope_constraint === "refuse" && scopeVerdict.unevaluated.length > 0) {
          problems.push(
            "the policy refuses unevaluated scope constraints and this grant carries " +
              [...scopeVerdict.unevaluated].sort().join(", "),
          );
        }
        if (appliedName !== policyName && inputs.policy === undefined) {
          policyName = appliedName;
          report.policy = appliedName;
          resolved = resolveInstant(receipt, policyName, inputs.evaluateAt ?? null);
          report.instant = resolved.instant === null ? null : fmt(resolved.instant);
          report.time = buildTime();
        }
        if (problems.length > 0) {
          set(
            "policy_compliance",
            CONTRADICTED,
            "the policy the receiver applies is not satisfied by this evidence",
            problems,
          );
          report.failures.push(...problems);
        } else if (gaps.length > 0) {
          set("policy_compliance", NOT_ESTABLISHED, gaps.join("; "), gaps);
          report.undecidable.push(...gaps);
        } else {
          set(
            "policy_compliance",
            ESTABLISHED,
            `the receiver holds policy ${show(applied.policy_id)} at ${computed}, it is the document the receipt names, and its requirements are satisfied; it governs authority at ${appliedName}`,
            [`policy_id=${show(applied.policy_id)}`, `policy.digest=${computed}`],
          );
        }
      }
    }
  }

  // authorization_decision -- the decision against the status in the same receipt.
  const status = obj(receipt.observed_status ?? receipt.receiver_observation);
  const decision = text(receipt.decision);
  if (Object.keys(status).length === 0) {
    set(
      "authorization_decision",
      NOT_ESTABLISHED,
      "the receipt carries no status block, so the decision cannot be compared with the status it claims to answer",
    );
  } else {
    const reason = text(status.reason_code);
    const revokedAt = parseInstant(status.revoked_at);
    const issued = parseInstant(receipt.issued_at);
    if (decision === "Allow") {
      if (reason !== undefined && REFUSED_CODES.includes(reason) && reason !== "revoked") {
        set(
          "authorization_decision",
          NOT_ESTABLISHED,
          `decision is Allow while the status records ${show(reason)}: the two records do not describe the same outcome, and neither is contradicted by the other`,
          [`reason_code=${reason}`],
        );
      } else if (reason === "revoked") {
        if (revokedAt === null) {
          set(
            "authorization_decision",
            NOT_ESTABLISHED,
            "decision is Allow while the status says the authority was gone, and no revocation time is recorded: whether the withdrawal preceded the decision cannot be told from this receipt",
            [`reason_code=${reason}`, "revoked_at=null"],
          );
          report.undecidable.push(
            "decision Allow with reason_code revoked and no revoked_at: the ordering of the withdrawal against the decision is unknown",
          );
        } else if (issued !== null && revokedAt.getTime() <= issued.getTime()) {
          set(
            "authorization_decision",
            CONTRADICTED,
            "decision is Allow, but the receipt's own status evidence says the authority was revoked no later than the receipt was issued",
            [`revoked_at=${fmt(revokedAt)}`, `issued_at=${fmt(issued)}`],
          );
          report.failures.push(
            `decision Allow contradicts the receipt's own status: revoked at ${fmt(revokedAt)}, no later than the receipt's own issued_at ${fmt(issued)}. The gate allowed an action its own evidence shows was no longer authorised`,
          );
        } else {
          set(
            "authorization_decision",
            ESTABLISHED,
            "decision is Allow and the revocation recorded in the status took effect after the decision, so the authority was live when the decision was made",
            [`revoked_at=${fmt(revokedAt)}`, `issued_at=${fmt(issued)}`],
          );
          report.notes.push(
            `authority was revoked at ${fmt(revokedAt)}, after this receipt was issued at ${fmt(issued)}: the decision stands for the instant it was taken`,
          );
        }
      } else if (reason === undefined || EXECUTED_CODES.includes(reason)) {
        set(
          "authorization_decision",
          ESTABLISHED,
          "decision is Allow and the status evidence does not contradict it",
          [`reason_code=${show(reason)}`],
        );
      } else {
        set(
          "authorization_decision",
          NOT_ESTABLISHED,
          `decision is Allow with an unrecognised reason_code ${show(reason)}`,
          [`reason_code=${reason}`],
        );
      }
    } else {
      set(
        "authorization_decision",
        NOT_ESTABLISHED,
        `decision is ${show(decision)}: this receipt records a refusal, not an authorisation`,
        [`reason_code=${show(reason)}`],
      );
    }
  }

  // expected_effect_match
  const payloadHash = text(action.payload_hash);
  const approved = text(authority.approved_effect_digest);
  if (payloadHash === undefined || payloadHash === "") {
    set(
      "expected_effect_match",
      NOT_ESTABLISHED,
      "the receipt carries no action.payload_hash, so no expected effect can be compared",
    );
  } else if (!authorityPresent) {
    set(
      "expected_effect_match",
      NOT_ESTABLISHED,
      "the receipt carries no authority object, so nothing authoriser-bound names the effect that was approved",
      [`action.payload_hash=${payloadHash}`],
    );
  } else if (approved === undefined || approved === "") {
    set("expected_effect_match", NOT_ESTABLISHED, "the authority names no approved effect digest");
  } else if (approved !== payloadHash) {
    set(
      "expected_effect_match",
      CONTRADICTED,
      "the authority approved one effect and the receipt says it acted on another",
      [`approved_effect_digest=${approved}`, `action.payload_hash=${payloadHash}`],
    );
    report.failures.push(
      `authority.approved_effect_digest is ${approved}, but action.payload_hash is ${payloadHash}: the receipt commits to an effect the authority did not approve`,
    );
  } else {
    const supplied = inputs.expectedPayloadHash ?? null;
    const stripped = supplied !== null && supplied.startsWith("sha256:") ? supplied.slice(7) : supplied;
    if (stripped !== null && stripped !== payloadHash) {
      set(
        "expected_effect_match",
        CONTRADICTED,
        "the authority-bound effect matches the receipt, but not the effect the caller authorised",
        [`caller=${stripped}`, `payload_hash=${payloadHash}`],
      );
      report.failures.push(
        `the caller authorised effect ${stripped}, the receipt acted on ${payloadHash}: the authority was bound to a different effect`,
      );
    } else {
      set(
        "expected_effect_match",
        ESTABLISHED,
        "the effect the receipt says it acted on is the effect the authority approved",
        [`approved_effect_digest=${approved}`],
      );
    }
  }

  // observed_execution_effect
  if (Object.keys(status).length === 0) {
    set("observed_execution_effect", NOT_ESTABLISHED, "no status block records an observed effect");
  } else {
    const reason = text(status.reason_code);
    const digest = text(status.response_digest);
    if (reason !== undefined && REFUSED_CODES.includes(reason)) {
      set(
        "observed_execution_effect",
        NOT_ESTABLISHED,
        `the status records ${show(reason)}: the effect was not reported as executed`,
        [`reason_code=${reason}`],
      );
    } else if (digest === undefined || digest === "") {
      set(
        "observed_execution_effect",
        NOT_ESTABLISHED,
        "the status block carries no response_digest, so the observed effect is not bound",
      );
    } else {
      set(
        "observed_execution_effect",
        ESTABLISHED,
        "the status block records an executed effect and binds it by digest",
        [`reason_code=${show(reason)}`, `response_digest=${digest}`],
      );
    }
  }

  // evaluation_time_validity
  if (resolved.instant === null) {
    set("evaluation_time_validity", NOT_ESTABLISHED, resolved.why ?? "no instant could be resolved");
    report.undecidable.push(resolved.why ?? "no evaluation instant could be resolved");
  } else if (v7) {
    const snapshot = inputs.snapshot ?? null;
    if (!authorityPresent) {
      set(
        "evaluation_time_validity",
        NOT_ESTABLISHED,
        "the receipt carries no authority object, so there is no window to read at an instant",
      );
    } else if (snapshot === null || !snapshot.verified) {
      set(
        "evaluation_time_validity",
        NOT_ESTABLISHED,
        `no verified authority-state statement was supplied, so whether the grant was live at ${fmt(resolved.instant)} is not answered by anything the issuer did not write`,
        [`instant=${fmt(resolved.instant)}`],
      );
    } else if (snapshot.revokedAt !== null && snapshot.revokedAt.getTime() <= resolved.instant.getTime()) {
      set(
        "evaluation_time_validity",
        CONTRADICTED,
        `the grant was withdrawn at ${fmt(snapshot.revokedAt)}, at or before the instant ${fmt(resolved.instant)}`,
        [`revoked_at=${fmt(snapshot.revokedAt)}`, `instant=${fmt(resolved.instant)}`],
      );
      report.failures.push(
        `authority revoked at ${fmt(snapshot.revokedAt)}, before the instant ${fmt(resolved.instant)}`,
      );
    } else {
      set(
        "evaluation_time_validity",
        ESTABLISHED,
        `the grant's window and the signed statement both place the authority live at ${fmt(resolved.instant)}`,
        [`instant=${fmt(resolved.instant)}`],
      );
    }
  } else {
    // `/5` reads whatever statement the caller supplied, including one it could
    // not verify. That is a known limit of this revision and `/7` closes it:
    // there, an unverified statement is never read as evidence. The two rule
    // sets are kept as published rather than quietly made to agree.
    const snapshot = inputs.snapshot ?? null;
    if (snapshot === null && Object.keys(status).length === 0) {
      set(
        "evaluation_time_validity",
        NOT_ESTABLISHED,
        "the receipt carries no status block and no signed authority-state snapshot was supplied, so whether the authority was live at the instant is not answered",
        [`instant=${fmt(resolved.instant)}`],
      );
    } else if (snapshot === null && status.reason_code === "revoked") {
      set(
        "evaluation_time_validity",
        NOT_ESTABLISHED,
        "the revocation time is only in the receipt's own status field, which the issuer writes; no independently signed authority-state evidence was supplied",
        [`instant=${fmt(resolved.instant)}`],
      );
    } else {
      const source = snapshot === null ? "the receipt's own status field" : "signed authority-state snapshot";
      const revokedAt = snapshot === null ? parseInstant(status.revoked_at) : snapshot.revokedAt;
      if (revokedAt === null) {
        set("evaluation_time_validity", ESTABLISHED, `no revocation is recorded in ${source}`, [
          `instant=${fmt(resolved.instant)}`,
        ]);
      } else if (revokedAt.getTime() <= resolved.instant.getTime()) {
        set(
          "evaluation_time_validity",
          CONTRADICTED,
          `authority was revoked before the evaluation instant according to ${source}`,
          [`revoked_at=${fmt(revokedAt)}`, `instant=${fmt(resolved.instant)}`],
        );
        report.failures.push(
          `authority revoked at ${fmt(revokedAt)}, before the evaluation instant ${fmt(resolved.instant)}`,
        );
      } else {
        set(
          "evaluation_time_validity",
          ESTABLISHED,
          `authority was still live at the evaluation instant: revocation at ${fmt(revokedAt)} follows it`,
          [`instant=${fmt(resolved.instant)}`],
        );
      }
    }
  }

  if (v7) {
    const admission = inputs.admission ?? null;
    if (admission === null) {
      set(
        "receiver_admission",
        NOT_ESTABLISHED,
        "the receiver supplied no admission policy, so whether this receiver admits the receipt is not a question this run asked",
      );
      report.admission = { admitted: "not_established", reason: "no admission policy supplied" };
    } else {
      const problems: string[] = [];
      const gaps: string[] = [];
      const required = Array.isArray(admission.required_dimensions) ? admission.required_dimensions : [];
      for (const name of required) {
        const claim = report.dimensions[String(name)];
        if (claim === undefined) {
          gaps.push(`the admission policy requires ${show(name)}, which is not a dimension here`);
        } else if (claim.state === CONTRADICTED) {
          problems.push(`the admission policy requires ${name} and it is contradicted`);
        } else if (claim.state !== ESTABLISHED) {
          gaps.push(`the admission policy requires ${name} and it is ${claim.state}`);
        }
      }
      const trusted = Array.isArray(admission.trusted_authorizers) ? admission.trusted_authorizers : [];
      if (trusted.length > 0) {
        const matched = trusted.some((entry) => {
          const item = obj(entry);
          return (
            item.authorizer_id === authority.authorizer_id &&
            (item.key_id === undefined || item.key_id === authority.authorizer_key_id)
          );
        });
        if (!matched) {
          problems.push(
            `the grant was issued by ${show(authority.authorizer_id)} under ${show(authority.authorizer_key_id)}, and this receiver accepts neither that authorizer nor that key`,
          );
        }
      }
      const pinned = text(admission.required_policy_digest);
      if (pinned !== undefined && pinned !== "") {
        const declared = text(issuerPolicy.digest);
        if (declared !== pinned) {
          problems.push(
            `this receiver admits only policy ${pinned}, and the grant names ${show(declared)}`,
          );
        }
      }
      if (problems.length > 0) {
        set("receiver_admission", CONTRADICTED, problems.join("; "), problems);
        report.failures.push(...problems);
        report.admission = { admitted: "contradicted", reasons: problems };
      } else if (gaps.length > 0) {
        set("receiver_admission", NOT_ESTABLISHED, gaps.join("; "), gaps);
        report.undecidable.push(...gaps);
        report.admission = { admitted: "not_established", reasons: gaps };
      } else {
        set(
          "receiver_admission",
          ESTABLISHED,
          "every dimension this receiver requires is established, and the grant comes from an authorizer it accepts",
          [`admission_id=${show(admission.admission_id)}`],
        );
        report.admission = { admitted: "established", policy_id: admission.admission_id ?? null };
      }
    }
  }

  void authorityState;
  return finish(report);
}

function finish(report: Report): Report {
  const states = report.rule_set.map((name) => report.dimensions[name]?.state ?? NOT_ESTABLISHED);
  if (states.includes(CONTRADICTED)) report.authorized_execution = CONTRADICTED;
  else if (states.every((state) => state === ESTABLISHED)) report.authorized_execution = ESTABLISHED;
  else report.authorized_execution = NOT_ESTABLISHED;
  return report;
}

export { signatureVerifies };
