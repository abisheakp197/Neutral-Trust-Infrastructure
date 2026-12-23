/**
 * The Merkle tree, checked against roots and paths produced by the Python
 * implementation, and then against the ways an inclusion proof can lie.
 */

import assert from "node:assert/strict";
import { test } from "node:test";
import { inclusionPath, merkleRoot, verifyInclusion } from "../src/merkle.ts";

const leaf = (byte: number) => byte.toString(16).padStart(2, "0").repeat(32);
const A = leaf(0xaa);
const B = leaf(0xbb);
const C = leaf(0xcc);

test("roots match Python for tree sizes 1, 2, 3, 7 and 17", () => {
  const cases: Array<[string[], string]> = [
    [[A], "4b852d9b8a86b7676fdc0d213a0885d6b9b6dd6d8b00964de08f32325e79d9e0"],
    [[A, B], "dcdda252cc1abb4ce60b182e4ab84fb8bda079fa7cbebbbde214235250d67b3c"],
    [[A, B, C], "0df0b315cb50de1e51e09dcc9713cdc695d1565cafe40685df718fba5ddae9b4"],
    [
      [1, 2, 3, 4, 5, 6, 7].map(leaf),
      "7348a4e8bf8bb6b64c43265910144da61de9bbeb8856c8c85b125e6238f65d61",
    ],
    [
      Array.from({ length: 17 }, (_value, index) => leaf(index + 1)),
      "0ea616ffe36d8f969147d53a8c9bd83e8860a5e1dc34dcc3ed0c12468b2fd90a",
    ],
  ];
  for (const [leaves, expected] of cases) {
    assert.equal(merkleRoot(leaves), expected, `tree of ${leaves.length}`);
  }
});

test("inclusion paths match Python and rebuild the head", () => {
  const leaves = [A, B, C];
  const root = merkleRoot(leaves);
  assert.deepEqual(inclusionPath(leaves, 0), [
    "8979a1674ccbe5e0208a75e452bed82fdbd1eadc821aab8f460df30223a42507",
    "5aea46ea6c2e36101ea213bcf6cf85f8f85c454a402f982eaad613fceab472e3",
  ]);
  for (let index = 0; index < leaves.length; index += 1) {
    assert.ok(verifyInclusion(leaves[index]!, index, leaves.length, inclusionPath(leaves, index), root));
  }
});

test("a promoted leaf needs a path that skips its level", () => {
  const leaves = [A, B, C];
  const root = merkleRoot(leaves);
  const promoted = inclusionPath(leaves, 2);
  assert.equal(promoted.length, 1);
  // The same leaf inside a two-leaf tree has a different path; using that path
  // against this tree must not rebuild the head.
  assert.equal(verifyInclusion(C, 2, 3, inclusionPath([A, C], 1), root), false);
});

test("an index outside the tree is refused", () => {
  const root = merkleRoot([A, B, C]);
  assert.equal(verifyInclusion(A, 3, 3, [], root), false);
  assert.equal(verifyInclusion(A, -1, 3, [], root), false);
});

test("a truncated or padded path is refused", () => {
  const leaves = [A, B, C];
  const root = merkleRoot(leaves);
  const path = inclusionPath(leaves, 0);
  assert.equal(verifyInclusion(A, 0, 3, path.slice(0, 1), root), false);
  assert.equal(verifyInclusion(A, 0, 3, [...path, path[0]!], root), false);
});

test("a path for a different tree must not verify against this head", () => {
  const left = merkleRoot([A, B, C]);
  const right = merkleRoot([A, B, C, leaf(0xdd)]);
  assert.notEqual(left, right);
  assert.equal(verifyInclusion(A, 0, 3, inclusionPath([A, B, C], 0), right), false);
});

test("an edited leaf changes the path result", () => {
  const leaves = [A, B, C];
  const root = merkleRoot(leaves);
  const path = inclusionPath(leaves, 1);
  assert.equal(verifyInclusion(leaf(0xba), 1, 3, path, root), false);
});
