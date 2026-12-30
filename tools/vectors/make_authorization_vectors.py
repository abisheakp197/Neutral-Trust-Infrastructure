"""Build the authorization vectors, one directory per case.

Each case is a receipt plus the inputs a verifier needs, and an `expected.json`
that states what the verifier must answer. The vectors are generated once and
committed, so the test that replays them needs no key material beyond the
public keys in the directory and no library beyond the verifier itself.

    python tools/vectors/make_authorization_vectors.py

Two keys are used for every case: `gate` signs the receipt, `authorizer` signs
the authority block and any authority-state snapshot. They are generated per run
and never written, so a regenerated vector set has different bytes and the same
verdicts.
"""

from __future__ import annotations

import json
import pathlib
import sys

from dilithium_py.ml_dsa import ML_DSA_87

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "nti-conformance" / "src"))

from nti_conformance.canonical import canonical_bytes, merkle_root, sha256_hex  # noqa: E402

OUT = ROOT / "interop" / "authorization-vectors"
ALG = "ML-DSA-87"

GATE_PK, GATE_SK = ML_DSA_87.keygen()
AUTH_PK, AUTH_SK = ML_DSA_87.keygen()
GATE_KEY_ID = "sha256:" + sha256_hex(GATE_PK)
AUTH_KEY_ID = "sha256:" + sha256_hex(AUTH_PK)

PAYLOAD = "a" * 64
OTHER_PAYLOAD = "b" * 64

AUTHORIZED_AT = "2027-05-01T09:00:00Z"
EXPIRES_AT = "2027-05-01T17:00:00Z"
ISSUED_AT = "2027-05-01T10:00:00Z"
RECORDED_AT = "2027-05-01T09:59:30Z"

CASES: list[dict] = []


def sign(key, document: dict) -> str:
    return ML_DSA_87.sign(key, canonical_bytes(document)).hex()


def authority(
    *,
    approved: str = PAYLOAD,
    authorized_at: str = AUTHORIZED_AT,
    expires_at: str = EXPIRES_AT,
    scope: dict | None = None,
) -> dict:
    block = {
        "schema": "nti.authority/1",
        "authorizer_id": "org:example:authority",
        "authorizer_key_id": AUTH_KEY_ID,
        "approved_effect_digest": approved,
        "scope": scope if scope is not None else {"capability": "reports:read", "amount_max": 5000},
        "authorized_at": authorized_at,
        "expires_at": expires_at,
    }
    block["authorization_id"] = "sha256:" + sha256_hex(
        canonical_bytes({k: v for k, v in block.items() if k not in ("signature", "authorization_id")})
    )
    # The authoriser signs the named block, so the name is covered by the
    # signature and cannot be re-pointed afterwards.
    block["signature"] = {"alg": ALG, "key_id": AUTH_KEY_ID, "value": sign(AUTH_SK, block)}
    return block


def status(*, reason="executed", revoked_at=None, recorded_at=RECORDED_AT, digest="c" * 64) -> dict:
    return {
        "reported_mode": "status_read",
        "reason_code": reason,
        "source_id": "status:example:authority-registry",
        "response_digest": digest,
        "revoked_at": revoked_at,
        "recorded_at": recorded_at,
    }


def receipt(
    *,
    decision="Allow",
    status_block=None,
    authority_block=None,
    payload=PAYLOAD,
    issued_at=ISSUED_AT,
    receipt_id="8f14e45f-ceea-467a-9c1e-000000000001",
    schema="nti.receipt.pq/5",
) -> dict:
    body = {
        "schema": schema,
        "receipt_id": receipt_id,
        "issued_at": issued_at,
        "action": {
            "actor": "agent:reports-reader@org:example",
            "capability_id": "reports:read",
            "capability_token_ref": "auth:" + sha256_hex(b"token"),
            "payload_hash": payload,
            "signer_id": "org:example",
        },
        "decision": decision,
        "observed_status": status_block if status_block is not None else status(),
    }
    if authority_block is not None:
        body["authority"] = authority_block
    leaves = [
        sha256_hex(canonical_bytes(body["action"])),
        sha256_hex(canonical_bytes({"decision": body["decision"]})),
        sha256_hex(canonical_bytes(body["observed_status"])),
        sha256_hex(canonical_bytes({"receipt_id": body["receipt_id"], "issued_at": body["issued_at"]})),
    ]
    if authority_block is not None:
        leaves.append(sha256_hex(canonical_bytes(authority_block)))
    body["merkle_root"] = merkle_root(leaves)
    body["signature"] = {"alg": ALG, "key_id": GATE_KEY_ID, "value": sign(GATE_SK, body)}
    return body


def authority_state(*, revoked_at=None, authorized_at=AUTHORIZED_AT, expires_at=EXPIRES_AT) -> dict:
    document = {
        "schema": "nti.authority-state/1",
        "authorizer_id": "org:example:authority",
        "authorized_at": authorized_at,
        "expires_at": expires_at,
        "revoked_at": revoked_at,
        "issued_at": "2027-05-01T18:00:00Z",
    }
    document["signature"] = {"alg": ALG, "key_id": AUTH_KEY_ID, "value": sign(AUTH_SK, document)}
    return document


def ed25519_receipt() -> dict:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    key = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    public = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    body = {
        "schema": "nti.receipt.pq/4",
        "receipt_id": "8f14e45f-ceea-467a-9c1e-000000000013",
        "issued_at": ISSUED_AT,
        "action": {
            "actor": "agent:reports-reader@org:example",
            "capability_id": "reports:read",
            "capability_token_ref": "auth:" + sha256_hex(b"token"),
            "payload_hash": PAYLOAD,
            "signer_id": "org:example",
        },
        "decision": "Allow",
        "observed_status": status(),
    }
    leaves = [
        sha256_hex(canonical_bytes(body["action"])),
        sha256_hex(canonical_bytes({"decision": body["decision"]})),
        sha256_hex(canonical_bytes(body["observed_status"])),
        sha256_hex(canonical_bytes({"receipt_id": body["receipt_id"], "issued_at": body["issued_at"]})),
    ]
    body["merkle_root"] = merkle_root(leaves)
    body["signature"] = {"alg": "Ed25519", "value": key.sign(canonical_bytes(body)).hex()}
    body["_public_key_hex"] = public.hex()
    return body


def case(name, *, receipt_doc, expect, args=None, state=None, why):
    CASES.append(
        {"name": name, "receipt": receipt_doc, "expect": expect, "args": args or [], "state": state, "why": why}
    )


def build() -> None:
    case(
        "01-authorized-execution-established",
        receipt_doc=receipt(authority_block=authority()),
        expect={"verdict": "PASS", "exit": 0, "authorized_execution": "established"},
        args=[
            "--require-authorized-execution",
            "--authorizer-key", "authorizer.pub",
            "--signer-key-id", GATE_KEY_ID,
            "--policy", "authority-at-execution",
            "--authority-state", "authority-state.json",
        ],
        state=authority_state(),
        why="signed by the expected gate key, authority bound to the same effect, live at the "
            "recorded instant, and a signed snapshot says no revocation",
    )
    case(
        "02-allow-with-revoked-authority",
        receipt_doc=receipt(
            authority_block=authority(),
            status_block=status(reason="revoked", revoked_at="2027-05-01T09:30:00Z"),
        ),
        expect={"verdict": "FAIL", "exit": 1, "authorized_execution": "contradicted"},
        why="revocation at 09:30 precedes issue at 10:00, and the decision is still Allow",
    )
    case(
        "03-allow-with-contradictory-status",
        receipt_doc=receipt(authority_block=authority(), status_block=status(reason="denied")),
        expect={"verdict": "PASS", "exit": 0, "authorized_execution": "not_established"},
        why="a denial in the status block leaves the execution claim unestablished; it is not a "
            "self-contradiction the verifier can call false, and the claim says so",
    )
    case(
        "04-missing-authorization-reference",
        receipt_doc=receipt(schema="nti.receipt.pq/4"),
        expect={"verdict": "PASS", "exit": 0, "authorized_execution": "not_established"},
        why="a /4 receipt verifies as bytes and establishes nothing about authorization",
    )
    case(
        "04b-missing-authorization-reference-required",
        receipt_doc=receipt(schema="nti.receipt.pq/4", receipt_id="8f14e45f-ceea-467a-9c1e-000000000002"),
        expect={"verdict": "INCONCLUSIVE", "exit": 2, "authorized_execution": "not_established"},
        args=["--require-authorized-execution"],
        why="the same receipt, asked the authorization question: the answer is that it cannot answer",
    )
    case(
        "05-expected-effect-mismatch",
        receipt_doc=receipt(authority_block=authority(approved=OTHER_PAYLOAD)),
        expect={"verdict": "FAIL", "exit": 1, "authorized_execution": "contradicted"},
        why="the receipt contradicts itself: one effect approved, another committed",
    )
    case(
        "06-expired-authority",
        receipt_doc=receipt(authority_block=authority()),
        expect={"verdict": "FAIL", "exit": 1, "authorized_execution": "contradicted"},
        args=["--policy", "authority-at-instant", "--evaluate-at", "2027-05-01T18:30:00Z"],
        why="evaluated at 18:30, after the authority's 17:00 expiry",
    )
    case(
        "07-revoked-before-instant",
        receipt_doc=receipt(authority_block=authority()),
        expect={"verdict": "FAIL", "exit": 1, "authorized_execution": "contradicted"},
        args=[
            "--policy", "authority-at-instant", "--evaluate-at", "2027-05-01T12:00:00Z",
            "--authority-state", "authority-state.json", "--authorizer-key", "authorizer.pub",
        ],
        state=authority_state(revoked_at="2027-05-01T11:00:00Z"),
        why="revoked at 11:00, evaluated at 12:00, with the revocation signed by the authorizer",
    )
    case(
        "08-revoked-after-instant",
        receipt_doc=receipt(authority_block=authority()),
        expect={"verdict": "INCONCLUSIVE", "exit": 2, "authorized_execution": "not_established"},
        args=[
            "--require-authorized-execution",
            "--policy", "authority-at-instant", "--evaluate-at", "2027-05-01T10:30:00Z",
            "--authority-state", "authority-state.json", "--authorizer-key", "authorizer.pub",
            "--signer-key-id", GATE_KEY_ID,
        ],
        state=authority_state(revoked_at="2027-05-01T11:00:00Z"),
        why="revoked at 11:00 and evaluated at 10:30: the authority's clock orders nothing, and no receiver record of applying the withdrawal is supplied",
    )
    case(
        "09-revocation-time-unknown",
        receipt_doc=receipt(
            authority_block=authority(),
            status_block=status(reason="revoked", revoked_at=None),
        ),
        expect={"verdict": "INCONCLUSIVE", "exit": 2, "authorized_execution": "not_established"},
        why="the status says revoked and records no time, so before and after cannot be told apart",
    )
    case(
        "10-acceptance-instant-missing",
        receipt_doc=receipt(authority_block=authority()),
        expect={"verdict": "INCONCLUSIVE", "exit": 2, "authorized_execution": "not_established"},
        args=["--policy", "authority-at-acceptance"],
        why="the acceptance policy asks a question the receipt cannot answer, so the answer is "
            "INCONCLUSIVE rather than a pass",
    )
    case(
        "10b-acceptance-instant-missing-required",
        receipt_doc=receipt(authority_block=authority(), receipt_id="8f14e45f-ceea-467a-9c1e-000000000010"),
        expect={"verdict": "INCONCLUSIVE", "exit": 2, "authorized_execution": "not_established"},
        args=["--policy", "authority-at-acceptance", "--require-authorized-execution"],
        why="asked for the acceptance question, the receipt cannot answer it",
    )
    case(
        "11-unverified-authority-state",
        receipt_doc=receipt(authority_block=authority()),
        expect={"verdict": "INCONCLUSIVE", "exit": 2, "authorized_execution": "not_established"},
        args=[
            "--policy", "authority-at-instant", "--evaluate-at", "2027-05-01T12:00:00Z",
            "--authority-state", "authority-state.json", "--require-authorized-execution",
        ],
        state=authority_state(revoked_at="2027-05-01T11:00:00Z"),
        why="no key for the snapshot's signer was supplied, so the snapshot is dropped and the "
            "revocation question is unanswered rather than answered",
    )
    case(
        "12-v6-unauthorized-execution",
        receipt_doc=receipt(schema="nti.receipt.pq/6", authority_block=authority(approved=OTHER_PAYLOAD)),
        expect={"verdict": "FAIL", "exit": 1, "authorized_execution": "contradicted"},
        why="the /6 schema requires authorized execution to be established, and this receipt "
            "contradicts its own authority",
    )
    case(
        "12b-v6-insufficient-evidence",
        receipt_doc=receipt(
            schema="nti.receipt.pq/6",
            authority_block=authority(),
            receipt_id="8f14e45f-ceea-467a-9c1e-000000000012",
        ),
        expect={"verdict": "INCONCLUSIVE", "exit": 2, "authorized_execution": "not_established"},
        why="a /6 receipt with nothing contradicted but no authorizer key, no instant evidence and "
            "no expected signer: the schema requires the claim, and the claim cannot be established",
    )
    case(
        "13-classical-signature-under-pq-schema",
        receipt_doc=ed25519_receipt(),
        expect={"verdict": "FAIL", "exit": 1, "authorized_execution": "contradicted"},
        why="nti.receipt.pq/* admits ML-DSA only; a classical signature there is a different claim",
    )


def main() -> int:
    build()
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "gate.pub").write_text(GATE_PK.hex() + "\n")
    (OUT / "authorizer.pub").write_text(AUTH_PK.hex() + "\n")
    (OUT / "gate.key-id").write_text(GATE_KEY_ID + "\n")
    manifest = {
        "schema": "nti.authorization-vectors/1",
        "note": "generated by tools/vectors/make_authorization_vectors.py; keys are per-run and public only",
        "cases": [],
    }
    for entry in CASES:
        directory = OUT / entry["name"]
        directory.mkdir(exist_ok=True)
        receipt_doc = dict(entry["receipt"])
        public_key_hex = receipt_doc.pop("_public_key_hex", GATE_PK.hex())
        (directory / "receipt.json").write_text(json.dumps(receipt_doc, indent=1, sort_keys=True) + "\n")
        (directory / "receipt.pub").write_text(public_key_hex + "\n")
        (directory / "authorizer.pub").write_text(AUTH_PK.hex() + "\n")
        if entry["state"] is not None:
            (directory / "authority-state.json").write_text(
                json.dumps(entry["state"], indent=1, sort_keys=True) + "\n"
            )
        expected = dict(entry["expect"])
        expected["args"] = entry["args"]
        expected["why"] = entry["why"]
        (directory / "expected.json").write_text(json.dumps(expected, indent=1, sort_keys=True) + "\n")
        manifest["cases"].append({"name": entry["name"], **entry["expect"], "why": entry["why"]})
    (OUT / "MANIFEST.json").write_text(json.dumps(manifest, indent=1, sort_keys=True) + "\n")
    print(f"wrote {len(CASES)} cases to {OUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
