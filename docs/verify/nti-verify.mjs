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
    // /4 moved the key id out of the signature object to the top level.
    const claimed = receipt?.signing_key_id ?? receipt?.signature?.key_id;
    const matches = id === claimed;
    add("key matches the claimed key id", matches, matches ? id.slice(0, 20) + "…" : "key id names a different key");
  }

  const enc = new TextEncoder();
  const domain = receipt?.merkle_domain ?? {};
  const leaves = receipt?.leaves;

  if (receipt?.schema === "nti.receipt.pq/4") {
    // /4 carries no leaves list: the verifier derives them, so an issuer cannot
    // supply a root and a leaf set that agree with each other but not with the body.
    const components = [
      receipt.action,
      { decision: receipt.decision },
      receipt.observed_status,
      { receipt_id: receipt.receipt_id, issued_at: receipt.issued_at },
    ];
    const digests = [];
    for (const component of components) {
      digests.push(toHex(await sha256(enc.encode(canonical(component)))));
    }
    const root = await merkleRoot(digests, "nti-s5-leaf-v1:", "nti-s5-node-v1:");
    add("merkle root matches the four components", root === receipt.merkle_root, "4 leaves, derived");

    const signer = receipt?.action?.signer_id;
    const hasSigner = typeof signer === "string" && signer.length > 0;
    add("signer_id is signed into the body", hasSigner, hasSigner ? signer : "missing");
    if (hasSigner) {
      const actor = receipt?.action?.actor;
      const at = typeof actor === "string" ? actor.lastIndexOf("@") : -1;
      const actorOperator = at > 0 ? actor.slice(at + 1) : null;
      const relation = actorOperator === null
        ? "actor names no operator"
        : actorOperator === signer
          ? "same operator as actor"
          : "different operator from actor";
      add("operator binding resolved", true, relation);
    }
  } else if (Array.isArray(leaves) && leaves.length) {
    const root = await merkleRoot(leaves, domain.leaf_prefix ?? "", domain.node_prefix ?? "");
    add("merkle root matches leaves", root === receipt.merkle_root, `${leaves.length} leaves`);
    if (leaves.length >= 4 && receipt.decision !== undefined) {
      const h = toHex(await sha256(enc.encode(canonical(receipt.decision))));
      const ok = h === leaves[3];
      add("decision is the one committed", ok, ok ? "matches leaf 4" : "differs from leaf 4");
    }
  } else {
    add("merkle root matches leaves", false, "no leaves");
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
