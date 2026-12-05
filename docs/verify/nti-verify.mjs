// Verifies an NTI receipt in the visitor's browser: nothing here trusts the
// server that delivered this page, and no private key is involved.

import { ml_dsa87 } from "./vendor/ml-dsa.js";

const HEX = /^[0-9a-fA-F]*$/;

function sorted(value) {
  if (Array.isArray(value)) return value.map(sorted);
  if (value && typeof value === "object") {
    const out = {};
    for (const key of Object.keys(value).sort()) out[key] = sorted(value[key]);
    return out;
  }
  return value;
}

export function canonical(value) {
  return JSON.stringify(sorted(value));
}

function fromHex(hex) {
  if (!HEX.test(hex) || hex.length % 2) throw new Error("not hex");
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function toHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

async function sha256(...parts) {
  const total = parts.reduce((n, p) => n + p.length, 0);
  const buf = new Uint8Array(total);
  let at = 0;
  for (const p of parts) {
    buf.set(p, at);
    at += p.length;
  }
  return new Uint8Array(await crypto.subtle.digest("SHA-256", buf));
}

export async function merkleRoot(leaves, leafPrefix, nodePrefix) {
  const lp = new TextEncoder().encode(leafPrefix);
  const np = new TextEncoder().encode(nodePrefix);
  const level = [];
  for (const leaf of leaves) level.push(await sha256(lp, fromHex(leaf)));
  let cur = level;
  while (cur.length > 1) {
    const next = [];
    for (let i = 0; i + 1 < cur.length; i += 2) next.push(await sha256(np, cur[i], cur[i + 1]));
    if (cur.length % 2) next.push(cur[cur.length - 1]);
    cur = next;
  }
  return toHex(cur[0]);
}

export async function verifyReceipt(receipt, publicKeyHex) {
  const checks = [];
  const add = (name, ok, detail) => checks.push({ name, ok, detail });

  add("schema present", typeof receipt?.schema === "string", receipt?.schema ?? "missing");

  const alg = receipt?.signature?.alg;
  add("algorithm is ML-DSA-87", alg === "ML-DSA-87", alg ?? "missing");

  let pub = null;
  try {
    pub = fromHex((publicKeyHex || "").trim());
  } catch {
    pub = null;
  }
  add("public key parses as hex", !!pub && pub.length > 0, pub ? `${pub.length} bytes` : "not hex");

  if (pub) {
    const id = "sha256:" + toHex(await sha256(pub));
    const matches = id === receipt?.signature?.key_id;
    add("key matches signature.key_id", matches, matches ? id.slice(0, 20) + "…" : "key_id names a different key");
  }

  const domain = receipt?.merkle_domain ?? {};
  const leaves = receipt?.leaves;
  if (Array.isArray(leaves) && leaves.length) {
    const root = await merkleRoot(leaves, domain.leaf_prefix ?? "", domain.node_prefix ?? "");
    add("merkle root matches leaves", root === receipt.merkle_root, `${leaves.length} leaves`);
  } else {
    add("merkle root matches leaves", false, "no leaves");
  }

  if (Array.isArray(leaves) && leaves.length >= 4 && receipt.decision !== undefined) {
    const h = toHex(await sha256(new TextEncoder().encode(canonical(receipt.decision))));
    const ok = h === leaves[3];
    add("decision is the one committed", ok, ok ? "matches leaf 4" : "differs from leaf 4");
  }

  if (pub && receipt?.signature?.value) {
    const body = { ...receipt };
    delete body.signature;
    let ok = false;
    try {
      ok = ml_dsa87.verify(fromHex(receipt.signature.value), new TextEncoder().encode(canonical(body)), pub);
    } catch {
      ok = false;
    }
    add("signature valid over the body", ok, ok ? "verified" : "verification failed");
  } else {
    add("signature valid over the body", false, "no key or no signature");
  }

  return { ok: checks.every((c) => c.ok), checks };
}
