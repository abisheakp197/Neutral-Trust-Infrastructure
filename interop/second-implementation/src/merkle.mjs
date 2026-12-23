// The Merkle rules from the specification: RFC 6962 in shape, ordered leaves,
// an odd node promoted unchanged and never duplicated, with this project's
// domain prefixes on the hashes.

import { sha256 } from '@noble/hashes/sha2.js';

export const LEAF_PREFIX = 'nti-s5-leaf-v1:';
export const NODE_PREFIX = 'nti-s5-node-v1:';

const utf8 = (text) => Buffer.from(text, 'utf8');

export function sha256Hex(bytes) {
  return Buffer.from(sha256(bytes)).toString('hex');
}

export function leafDigest(leafHex) {
  return sha256(concat(utf8(LEAF_PREFIX), Buffer.from(leafHex, 'hex')));
}

export function nodeDigest(left, right) {
  return sha256(concat(utf8(NODE_PREFIX), left, right));
}

function concat(...parts) {
  return Buffer.concat(parts);
}

export function levelsOf(leaves) {
  let level = leaves.map(leafDigest);
  const levels = [level];
  while (level.length > 1) {
    const next = [];
    for (let i = 0; i + 1 < level.length; i += 2) {
      next.push(nodeDigest(level[i], level[i + 1]));
    }
    if (level.length % 2 === 1) next.push(level[level.length - 1]);
    levels.push(next);
    level = next;
  }
  return levels;
}

export function merkleRoot(leaves) {
  if (leaves.length === 0) throw new Error('a tree has at least one leaf');
  const levels = levelsOf(leaves);
  return Buffer.from(levels[levels.length - 1][0]).toString('hex');
}

export function inclusionPath(leaves, index) {
  const levels = levelsOf(leaves);
  const path = [];
  let position = index;
  for (const level of levels.slice(0, -1)) {
    if (position % 2 === 1) path.push(Buffer.from(level[position - 1]).toString('hex'));
    else if (position + 1 < level.length) path.push(Buffer.from(level[position + 1]).toString('hex'));
    position = Math.floor(position / 2);
  }
  return path;
}

export function verifyInclusion(leafHex, index, treeSize, path, rootHex) {
  if (!Number.isInteger(index) || index < 0 || index >= treeSize) return false;
  if (!Array.isArray(path) || !path.every((item) => typeof item === 'string')) return false;
  let node = leafDigest(leafHex);
  let position = index;
  let size = treeSize;
  const remaining = [...path];
  while (size > 1) {
    if (position % 2 === 1) {
      if (remaining.length === 0) return false;
      node = nodeDigest(Buffer.from(remaining.shift(), 'hex'), node);
    } else if (position + 1 < size) {
      if (remaining.length === 0) return false;
      node = nodeDigest(node, Buffer.from(remaining.shift(), 'hex'));
    }
    position = Math.floor(position / 2);
    size = Math.ceil(size / 2);
  }
  return remaining.length === 0 && Buffer.from(node).toString('hex') === rootHex;
}
