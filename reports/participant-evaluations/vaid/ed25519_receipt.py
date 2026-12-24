"""Can an Ed25519-signed NTI receipt be verified by NTI's own verifier?

VAID and Creduent both sign with Ed25519. NTI's receipt layer can mint an Ed25519
receipt (`nti_algorithms.Ed25519Signer`, status "implemented"). `nti-conformance`
implements ML-DSA only. This script builds the receipt and asks each verifier, so the
boundary is measured rather than asserted.

    python ed25519_receipt.py

Writes `vectors/`. The private key is a fixed seed — a test vector, never a key to trust.
"""

from __future__ import annotations

import json
import pathlib
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "integrations" / "agentic-datacenter"))

import nti_algorithms  # noqa: E402
import nti_receipt  # noqa: E402
from ube_foundation import Ed25519KeyPair  # noqa: E402

OUT = HERE / "vectors"
SEED = bytes.fromhex("11" * 32)

ATTESTATION = {
    "schema": "nti.mapping.vaid-attestation/1",
    "note": "written to the shape VAID documents for this exercise; not produced by VAID tooling",
    "subject": "agent:reports-reader@org:solara-example",
    "delegated_from": "agent:manager@org:solara-example",
    "scope": ["reports:read"],
    "parent_scope": ["reports:read", "reports:write"],
    "issued_at": "2027-03-02T09:00:00Z",
    "expires_at": "2027-03-02T17:00:00Z",
    "revocation": {"status": "active", "checked_at": "2027-03-02T09:00:00Z"},
}


def main() -> int:
    OUT.mkdir(exist_ok=True)
    key = Ed25519KeyPair.from_private_key_bytes(SEED)
    signer = nti_algorithms.signer(key, "Ed25519")

    attestation = dict(ATTESTATION)
    attestation["signature"] = {"alg": "Ed25519", "value": signer.sign(nti_receipt.canonical_bytes(ATTESTATION))}

    receipt = nti_receipt.build_v4(
        action={
            "actor": ATTESTATION["subject"],
            "capability_id": "cap:reports:read",
            "capability_token_ref": "vaid:" + signer.key_id(),
            "payload_hash": nti_receipt.sha256_hex(nti_receipt.canonical_bytes(ATTESTATION)),
            "signer_id": "org:solara-example:gate",
        },
        decision="Allow",
        observed_status={
            "reported_mode": "status_read",
            "reason_code": "executed",
            "source_id": "status:solara:vaid-registry",
            "response_digest": nti_receipt.sha256_hex(nti_receipt.canonical_bytes(attestation)),
            "revoked_at": None,
            "recorded_at": "2027-03-02T09:00:00Z",
        },
        signing_key=key,
        algorithm="Ed25519",
        receipt_id="9c2a5b70-0001-4000-8000-000000000001",
        issued_at="2027-03-02T09:00:01Z",
    )

    (OUT / "ed25519-receipt.json").write_text(json.dumps(receipt, indent=1, sort_keys=True) + "\n")
    (OUT / "ed25519-attestation.json").write_text(json.dumps(attestation, indent=1, sort_keys=True) + "\n")
    # The signature covers canonical bytes, not the file's own formatting. Writing
    # them out is what lets the raw-signature path check the same message the
    # producer signed; passing the pretty-printed file would check different bytes
    # and fail for a reason that has nothing to do with Ed25519.
    (OUT / "ed25519-attestation.canonical").write_bytes(nti_receipt.canonical_bytes(ATTESTATION))
    public_hex = bytes(key.public_key_bytes()).hex()
    (OUT / "ed25519.pub").write_text(public_hex + "\n")

    print(f"receipt signature alg  {receipt['signature']['alg']}")
    print(f"public key (32 bytes)  {public_hex}")
    print()

    verdict = nti_receipt.verify(receipt, nti_algorithms.verifier("Ed25519", public_hex))
    print(f"nti_receipt.verify (library, Ed25519)                    {'PASS' if not verdict else verdict}")
    print(f"  signature key id                                       {receipt['signature'].get('key_id', receipt['action']['capability_token_ref'])}")

    # The same receipt under the classical profile: same bytes, same key, and a
    # rule set that admits the algorithm the producer actually signs with.
    classical = {key_name: value for key_name, value in receipt.items() if key_name != "signature"}
    classical["schema"] = "nti.receipt.ed25519/1"
    classical["signature"] = {
        "alg": "Ed25519",
        "key_id": signer.key_id(),
        "value": signer.sign(nti_receipt.canonical_bytes(classical)),
    }
    (OUT / "ed25519-receipt-classical-profile.json").write_text(
        json.dumps(classical, indent=1, sort_keys=True) + "\n"
    )

    commands = {
        "nti-conformance --receipt (Ed25519 public key)": [
            "--receipt", str(OUT / "ed25519-receipt.json"), "--public-key", str(OUT / "ed25519.pub"),
        ],
        "nti-conformance --receipt (classical profile)": [
            "--receipt", str(OUT / "ed25519-receipt-classical-profile.json"),
            "--public-key", str(OUT / "ed25519.pub"),
        ],
        "nti-conformance --alg Ed25519 (raw signature)": [
            "--alg", "Ed25519", "--public-key", str(OUT / "ed25519.pub"),
            "--message", str(OUT / "ed25519-attestation.canonical"), "--signature", attestation["signature"]["value"],
        ],
    }
    for label, args in commands.items():
        completed = subprocess.run([sys.executable, "-m", "nti_conformance.cli", *args], capture_output=True, text=True, cwd=ROOT)
        lines = [line for line in (completed.stdout or completed.stderr).strip().splitlines() if line.strip()]
        print(f"{label}: {lines[0] if lines else ''} (exit {completed.returncode})")
        for line in lines[1:3]:
            print(f"  {line.strip()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
