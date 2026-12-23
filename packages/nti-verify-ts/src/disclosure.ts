/**
 * Verify a selective-disclosure bundle: one argument field revealed, the rest
 * still hidden, and a proof that the revealed field sits under the root the
 * receipt signed.
 *
 * The leaf and node prefixes are the ones the Python producer writes, so a
 * bundle built by the proxy verifies here and a bundle built here verifies
 * there. Leaf paths are a segment list, not a parsed string: `{"a.b": 1}` and
 * `{"a": {"b": 1}}` are different fields, and a verifier that split on dots
 * would confuse them.
 */

import { canonicalBytes } from "./canonical.ts";
import { bytesToHex, hexToBytes, sha256 } from "./merkle.ts";
import { isObject, type Obj } from "./verify.ts";
import { JsonNumber, num, type JsonValue } from "./json-strict.ts";

export const LEAF_PREFIX = "nti-args-leaf-v1:";
export const NODE_PREFIX = "nti-args-node-v1:";
export const BUNDLE_VERSION = 1;

const encoder = new TextEncoder();

export type Segment = string | number;
export type Segments = Segment[];

/**
 * The reader keeps numbers as `JsonNumber`, so a segment has to be unwrapped
 * before it can be used: an array index is a number, and `typeof` on the wrapper
 * says otherwise.
 */
function numberOf(value: JsonValue | undefined): number | undefined {
  if (typeof value === "number") return value;
  return num(value);
}

function toSegment(value: JsonValue | undefined): Segment | undefined {
  if (typeof value === "number") return value;
  if (typeof value === "string") return value;
  if (value instanceof JsonNumber) return value.isInteger ? value.value : undefined;
  return undefined;
}

export function render(segments: Segments): string {
  const parts: string[] = [];
  for (const segment of segments) {
    if (typeof segment === "number") {
      if (parts.length > 0) parts[parts.length - 1] += `[${segment}]`;
      else parts.push(`[${segment}]`);
    } else {
      parts.push(segment.replace(/\\/g, "\\\\").replace(/\./g, "\\.").replace(/\[/g, "\\[").replace(/\]/g, "\\]"));
    }
  }
  return parts.join(".");
}

export function leafDigest(segments: Segments, value: JsonValue): Uint8Array {
  // The canonical writer knows only `JsonNumber`, so a plain number has to be
  // wrapped with the lexeme it would have had in the document.
  const wrapped = segments.map((segment) =>
    typeof segment === "number" ? new JsonNumber(String(segment)) : segment,
  );
  return sha256(
    encoder.encode(LEAF_PREFIX),
    canonicalBytes({ segments: wrapped as unknown as JsonValue, value }),
  );
}

function nodeDigest(left: Uint8Array, right: Uint8Array): Uint8Array {
  return sha256(encoder.encode(NODE_PREFIX), left, right);
}

function rootFromProof(leaf: Uint8Array, index: number, treeSize: number, siblings: string[]): string {
  let node = leaf;
  let position = index;
  let size = treeSize;
  const remaining = [...siblings];
  while (size > 1) {
    if (position % 2 === 1) {
      const sibling = remaining.shift();
      if (sibling === undefined) throw new Error("proof ends before the tree does");
      node = nodeDigest(hexToBytes(sibling), node);
    } else if (position + 1 < size) {
      const sibling = remaining.shift();
      if (sibling === undefined) throw new Error("proof ends before the tree does");
      node = nodeDigest(node, hexToBytes(sibling));
    }
    position = Math.floor(position / 2);
    size = Math.ceil(size / 2);
  }
  if (remaining.length > 0) throw new Error("proof carries hashes the tree does not use");
  return bytesToHex(node);
}

export interface DisclosureResult {
  ok: boolean;
  root: string | null;
  fields: string[];
  problems: string[];
}

export function verifyDisclosure(bundle: unknown, expectedRoot?: string): DisclosureResult {
  const problems: string[] = [];
  const result: DisclosureResult = { ok: false, root: null, fields: [], problems };
  if (!isObject(bundle as JsonValue)) {
    problems.push("bundle is not an object");
    return result;
  }
  const document = bundle as Obj;
  if (numberOf(document.v) !== BUNDLE_VERSION) {
    problems.push(`bundle version is ${JSON.stringify(document.v ?? null)}, expected ${BUNDLE_VERSION}`);
    return result;
  }
  const root = document.root;
  const treeSize = numberOf(document.tree_size);
  const fields = document.fields;
  const proofs = document.proofs;
  if (typeof root !== "string" || !/^[0-9a-f]{64}$/.test(root)) {
    problems.push("bundle.root is not a sha256 hex digest");
    return result;
  }
  result.root = root;
  if (treeSize === undefined || !Number.isInteger(treeSize) || treeSize < 1) {
    problems.push("bundle.tree_size is not a positive integer");
    return result;
  }
  if (!Array.isArray(fields) || !Array.isArray(proofs)) {
    problems.push("bundle.fields and bundle.proofs must be lists");
    return result;
  }
  if (fields.length === 0) {
    problems.push("bundle reveals no fields, so it proves nothing");
    return result;
  }
  if (fields.length !== proofs.length) {
    problems.push("bundle has a different number of fields and proofs");
    return result;
  }

  const proofByPath = new Map<string, Obj>();
  for (const proof of proofs) {
    if (!isObject(proof) || typeof proof.path !== "string") {
      problems.push("a proof names no path");
      continue;
    }
    if (proofByPath.has(proof.path)) {
      problems.push(`path ${JSON.stringify(proof.path)} appears twice, so one of the two is not the field it claims`);
      continue;
    }
    proofByPath.set(proof.path, proof);
  }

  const revealed = new Set<string>();
  for (const field of fields) {
    if (!isObject(field) || typeof field.path !== "string") {
      problems.push("a revealed field has no path");
      continue;
    }
    const path = field.path;
    const rawSegments = field.segments;
    const segments = Array.isArray(rawSegments) ? rawSegments.map(toSegment) : undefined;
    if (!segments || segments.some((segment) => segment === undefined)) {
      problems.push(`field ${JSON.stringify(path)} does not name its segments`);
      continue;
    }
    const named = segments as Segments;
    if (render(named) !== path) {
      problems.push(
        `field ${JSON.stringify(path)} is not the name its segments render to ` +
          `(${JSON.stringify(render(named))}): the label and the committed leaf disagree`,
      );
      continue;
    }
    const proof = proofByPath.get(path);
    if (!proof) {
      problems.push(`field ${JSON.stringify(path)} has no inclusion proof`);
      continue;
    }
    const index = numberOf(proof.index);
    const siblings = proof.siblings;
    if (index === undefined || !Number.isInteger(index) || !Array.isArray(siblings)) {
      problems.push(`proof for ${JSON.stringify(path)} is malformed`);
      continue;
    }
    if (index < 0 || index >= treeSize) {
      problems.push(`proof for ${JSON.stringify(path)} points outside the tree`);
      continue;
    }
    try {
      const rebuilt = rootFromProof(
        leafDigest(named, field.value ?? null),
        index,
        treeSize,
        siblings.map((sibling) => String(sibling)),
      );
      if (rebuilt !== root) {
        problems.push(
          `field ${JSON.stringify(path)} does not rebuild the root: it is not from the call this receipt commits to`,
        );
        continue;
      }
    } catch (error) {
      problems.push(`proof for ${JSON.stringify(path)}: ${(error as Error).message}`);
      continue;
    }
    revealed.add(path);
  }

  for (const path of proofByPath.keys()) {
    if (!revealed.has(path) && !problems.some((problem) => problem.includes(JSON.stringify(path)))) {
      problems.push(`proof for ${JSON.stringify(path)} reveals no field`);
    }
  }
  result.fields = [...revealed].sort();
  if (expectedRoot !== undefined && root !== expectedRoot) {
    problems.push(`bundle root ${root} is not the root this receipt signs (${expectedRoot})`);
  }
  result.ok = problems.length === 0;
  return result;
}
