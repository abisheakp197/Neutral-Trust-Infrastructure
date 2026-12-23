/**
 * The Merkle tree the receipts commit to, in the same shape as the Python side:
 * RFC 6962 ordering, odd node promoted unchanged (never duplicated), and this
 * project's domain prefixes so a leaf cannot be passed off as a node.
 */

import { createHash } from "node:crypto";

export const LEAF_PREFIX = "nti-s5-leaf-v1:";
export const NODE_PREFIX = "nti-s5-node-v1:";

export function sha256(...parts: Uint8Array[]): Uint8Array {
  const hash = createHash("sha256");
  for (const part of parts) hash.update(part);
  return new Uint8Array(hash.digest());
}

export function sha256Hex(...parts: Uint8Array[]): string {
  const hash = createHash("sha256");
  for (const part of parts) hash.update(part);
  return hash.digest("hex");
}

const encoder = new TextEncoder();

export function hexToBytes(hex: string): Uint8Array {
  if (hex.length % 2 !== 0 || /[^0-9a-fA-F]/.test(hex)) throw new Error("not hex");
  const bytes = new Uint8Array(hex.length / 2);
  for (let index = 0; index < bytes.length; index += 1) {
    bytes[index] = parseInt(hex.slice(index * 2, index * 2 + 2), 16);
  }
  return bytes;
}

export function bytesToHex(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("hex");
}

export function leafDigest(leafHex: string): Uint8Array {
  return sha256(encoder.encode(LEAF_PREFIX), hexToBytes(leafHex));
}

export function nodeDigest(left: Uint8Array, right: Uint8Array): Uint8Array {
  return sha256(encoder.encode(NODE_PREFIX), left, right);
}

export function levelsOf(leaves: string[]): Uint8Array[][] {
  const levels: Uint8Array[][] = [leaves.map(leafDigest)];
  while (levels[levels.length - 1]!.length > 1) {
    const level = levels[levels.length - 1]!;
    const next: Uint8Array[] = [];
    for (let index = 0; index + 1 < level.length; index += 2) {
      next.push(nodeDigest(level[index]!, level[index + 1]!));
    }
    if (level.length % 2 === 1) next.push(level[level.length - 1]!);
    levels.push(next);
  }
  return levels;
}

export function merkleRoot(leaves: string[]): string {
  if (leaves.length === 0) throw new Error("a tree with no leaves has no root");
  const levels = levelsOf(leaves);
  return bytesToHex(levels[levels.length - 1]![0]!);
}

export function inclusionPath(leaves: string[], index: number): string[] {
  const levels = levelsOf(leaves);
  const path: string[] = [];
  let position = index;
  for (const level of levels.slice(0, -1)) {
    if (position % 2 === 1) path.push(bytesToHex(level[position - 1]!));
    else if (position + 1 < level.length) path.push(bytesToHex(level[position + 1]!));
    position = Math.floor(position / 2);
  }
  return path;
}

/**
 * Rebuild the head from one leaf and its path. A promoted node has no sibling at
 * its level, so the path skips that level; consuming one entry per level would
 * accept a path built for a different tree shape, which is the failure worth
 * refusing.
 */
export function verifyInclusion(
  leafHex: string,
  index: number,
  treeSize: number,
  path: string[],
  rootHex: string,
): boolean {
  if (!Number.isInteger(index) || index < 0 || index >= treeSize) return false;
  let node = leafDigest(leafHex);
  let position = index;
  let size = treeSize;
  const remaining = [...path];
  while (size > 1) {
    if (position % 2 === 1) {
      const sibling = remaining.shift();
      if (sibling === undefined) return false;
      node = nodeDigest(hexToBytes(sibling), node);
    } else if (position + 1 < size) {
      const sibling = remaining.shift();
      if (sibling === undefined) return false;
      node = nodeDigest(node, hexToBytes(sibling));
    }
    position = Math.floor(position / 2);
    size = Math.ceil(size / 2);
  }
  return remaining.length === 0 && bytesToHex(node) === rootHex;
}
