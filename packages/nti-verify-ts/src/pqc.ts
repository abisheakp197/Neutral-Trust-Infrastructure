/**
 * ML-DSA verification, so a JavaScript stack does not need a Python sidecar to
 * check a receipt.
 *
 * The length table is checked before the call: a verifier that hands a wrong-size
 * signature to a library and reports whatever comes back is reporting on the
 * library's argument checks, not on the receipt.
 */

import { ml_dsa44, ml_dsa65, ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";

export interface Algorithm {
  name: string;
  publicKeyLength: number;
  signatureLength: number;
  verify: (signature: Uint8Array, message: Uint8Array, publicKey: Uint8Array) => boolean;
}

export const ALGORITHMS: Record<string, Algorithm> = {
  "ML-DSA-87": { name: "ML-DSA-87", publicKeyLength: 2592, signatureLength: 4627, verify: ml_dsa87.verify },
  "ML-DSA-65": { name: "ML-DSA-65", publicKeyLength: 1952, signatureLength: 3309, verify: ml_dsa65.verify },
  "ML-DSA-44": { name: "ML-DSA-44", publicKeyLength: 1312, signatureLength: 2420, verify: ml_dsa44.verify },
};

export function algorithmFor(name: unknown): Algorithm | undefined {
  return typeof name === "string" ? ALGORITHMS[name] : undefined;
}

export function signatureVerifies(
  algorithm: string,
  publicKey: Uint8Array,
  signatureHex: unknown,
  message: Uint8Array,
): boolean {
  const spec = algorithmFor(algorithm);
  if (!spec) return false;
  if (publicKey.length !== spec.publicKeyLength) return false;
  if (typeof signatureHex !== "string" || signatureHex.length === 0) return false;
  let signature: Uint8Array;
  try {
    signature = hexToBytesStrict(signatureHex);
  } catch {
    return false;
  }
  if (signature.length !== spec.signatureLength) return false;
  try {
    return spec.verify(signature, message, publicKey) === true;
  } catch {
    return false;
  }
}

export function hexToBytesStrict(hex: string): Uint8Array {
  if (typeof hex !== "string" || hex.length % 2 !== 0 || /[^0-9a-fA-F]/.test(hex)) {
    throw new Error("not hex");
  }
  return new Uint8Array(Buffer.from(hex, "hex"));
}
