// Receipt verification, /3 to /5, written from the specification.
//
// The rules this file implements, and refuses to relax:
//   the root commits to one digest per slot, all recomputed from the receipt
//   the signature covers the receipt body with the signature removed
//   a /4 root does not cover an authority block, so a /4 receipt carrying one
//   is refused rather than half checked
//   an algorithm this file cannot compute is "undecidable", never "fine"

import { ed25519 } from '@noble/curves/ed25519.js';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';

import { CanonicalisationError, canonicalBytes, loadsStrict } from './canonical.mjs';
import { merkleRoot, sha256Hex } from './merkle.mjs';

export const ALGORITHMS = ['Ed25519', 'ML-DSA-87'];
export const V4_ACTION_KEYS = [
  'actor', 'capability_id', 'capability_token_ref', 'payload_hash', 'signer_id',
];
export const V4_STATUS_KEYS = [
  'reported_mode', 'reason_code', 'source_id', 'response_digest', 'revoked_at', 'recorded_at',
];

export const PASS = 'PASS';
export const FAIL = 'FAIL';
export const INCONCLUSIVE = 'INCONCLUSIVE';

export function v4Leaves(receipt) {
  return [
    sha256Hex(canonicalBytes(receipt.action)),
    sha256Hex(canonicalBytes({ decision: receipt.decision })),
    sha256Hex(canonicalBytes(receipt.observed_status)),
    sha256Hex(canonicalBytes({ receipt_id: receipt.receipt_id, issued_at: receipt.issued_at })),
  ];
}

export function v5Leaves(receipt) {
  if (typeof receipt.authority !== 'object' || receipt.authority === null || Array.isArray(receipt.authority)) {
    throw new CanonicalisationError('a /5 receipt must carry an authority object to be rooted');
  }
  return [...v4Leaves(receipt), sha256Hex(canonicalBytes(receipt.authority))];
}

export function verifySignature(algorithm, publicKeyHex, message, signatureHex) {
  try {
    if (algorithm === 'Ed25519') {
      return ed25519.verify(Buffer.from(signatureHex, 'hex'), message, Buffer.from(publicKeyHex, 'hex'));
    }
    if (algorithm === 'ML-DSA-87') {
      return ml_dsa87.verify(
        Buffer.from(signatureHex, 'hex'), message, Buffer.from(publicKeyHex, 'hex'),
      );
    }
  } catch (error) {
    return false;
  }
  return false;
}

export function verifyReceipt(receipt, publicKeyHex) {
  const failures = [];
  const undecidable = [];
  const signature = receipt.signature ?? {};
  const algorithm = signature.alg;
  if (!ALGORITHMS.includes(algorithm)) {
    undecidable.push(`algorithm ${JSON.stringify(algorithm)} is not one this tool can check`);
    return { verdict: INCONCLUSIVE, failures, undecidable };
  }
  const body = canonicalBytes(
    Object.fromEntries(Object.entries(receipt).filter(([key]) => key !== 'signature')),
  );

  const schema = receipt.schema;
  const known = ['nti.receipt.pq/3', 'nti.receipt.pq/4', 'nti.receipt.pq/5'];
  if (!known.includes(schema)) {
    undecidable.push(`schema ${JSON.stringify(schema)} is not one this tool can check`);
    return { verdict: INCONCLUSIVE, failures, undecidable };
  }

  if (schema !== 'nti.receipt.pq/3') {
    const required = ['receipt_id', 'issued_at', 'action', 'decision', 'observed_status', 'merkle_root'];
    if (schema === 'nti.receipt.pq/5') required.push('authority');
    const missing = required.filter((key) => !(key in receipt));
    if (missing.length > 0) {
      undecidable.push(`receipt is missing ${missing.join(', ')}`);
      return { verdict: INCONCLUSIVE, failures, undecidable };
    }
    if (typeof receipt.action !== 'object' || receipt.action === null) {
      undecidable.push('action is not an object');
      return { verdict: INCONCLUSIVE, failures, undecidable };
    }
    if (typeof receipt.observed_status !== 'object' || receipt.observed_status === null) {
      undecidable.push('observed_status is not an object');
      return { verdict: INCONCLUSIVE, failures, undecidable };
    }
    const absent = V4_ACTION_KEYS.filter((key) => !receipt.action[key]);
    if (absent.length > 0) {
      undecidable.push(`action is missing ${absent.join(', ')}`);
      return { verdict: INCONCLUSIVE, failures, undecidable };
    }
    const absentStatus = V4_STATUS_KEYS.filter((key) => !(key in receipt.observed_status));
    if (absentStatus.length > 0) {
      undecidable.push(`observed_status is missing ${absentStatus.join(', ')}`);
      return { verdict: INCONCLUSIVE, failures, undecidable };
    }
    if (!['Allow', 'Deny'].includes(receipt.decision)) {
      undecidable.push(`decision is ${JSON.stringify(receipt.decision)}, expected Allow or Deny`);
      return { verdict: INCONCLUSIVE, failures, undecidable };
    }
    if (schema === 'nti.receipt.pq/4' && 'authority' in receipt) {
      // A /4 root has four leaves and none of them is the authority, so the
      // block travels unsigned. Refusing is the only honest reading.
      failures.push(
        'a /4 receipt carries an authority block, which its root does not cover',
      );
    }
    let expected = null;
    try {
      expected = merkleRoot(schema === 'nti.receipt.pq/5' ? v5Leaves(receipt) : v4Leaves(receipt));
    } catch (error) {
      undecidable.push(error.message);
      return { verdict: INCONCLUSIVE, failures, undecidable };
    }
    if (receipt.merkle_root !== expected) {
      failures.push(`merkle root is ${receipt.merkle_root}, recomputed ${expected}`);
    }
  }

  const signatureOk = verifySignature(algorithm, publicKeyHex, body, signature.value ?? '');
  if (!signatureOk) {
    failures.push(`${algorithm} signature does not verify over the receipt body`);
  }
  const verdict = failures.length > 0 ? FAIL : PASS;
  return { verdict, failures, undecidable };
}

export { loadsStrict, canonicalBytes };
