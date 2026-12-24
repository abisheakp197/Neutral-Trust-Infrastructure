"""Algorithm admission: what each rule set accepts, and what it says when it does not.

The verifier used to answer INCONCLUSIVE for every algorithm it did not implement,
which conflated two different facts: "I cannot check this" and "this document
claims a rule set whose algorithm rules it breaks". The second is a definite
answer, and these tests hold that line.
"""

from __future__ import annotations

import json

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from nti_conformance import cli
from nti_conformance.canonical import canonical_bytes, merkle_root, sha256_hex

PAYLOAD = "a" * 64
STATUS = {
    "reported_mode": "status_read",
    "reason_code": "executed",
    "source_id": "status:test",
    "response_digest": "c" * 64,
    "revoked_at": None,
    "recorded_at": "2027-05-01T09:59:30Z",
}


def ed25519_key():
    key = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    return key, key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def receipt(schema: str, alg: str, sign, public_hex: str, *, key_id: str | None = None) -> dict:
    body = {
        "schema": schema,
        "receipt_id": "8f14e45f-ceea-467a-9c1e-0000000000aa",
        "issued_at": "2027-05-01T10:00:00Z",
        "action": {
            "actor": "agent:reader@org:test",
            "capability_id": "reports:read",
            "capability_token_ref": "auth:" + sha256_hex(b"t"),
            "payload_hash": PAYLOAD,
            "signer_id": "org:test",
        },
        "decision": "Allow",
        "observed_status": STATUS,
    }
    leaves = [
        sha256_hex(canonical_bytes(body["action"])),
        sha256_hex(canonical_bytes({"decision": body["decision"]})),
        sha256_hex(canonical_bytes(body["observed_status"])),
        sha256_hex(canonical_bytes({"receipt_id": body["receipt_id"], "issued_at": body["issued_at"]})),
    ]
    body["merkle_root"] = merkle_root(leaves)
    signature = {"alg": alg, "value": sign(canonical_bytes(body)).hex()}
    if key_id:
        signature["key_id"] = key_id
    body["signature"] = signature
    return body


def write(tmp_path, document: dict, public_hex: str):
    receipt_path = tmp_path / "receipt.json"
    receipt_path.write_text(json.dumps(document), encoding="utf-8")
    key_path = tmp_path / "receipt.pub"
    key_path.write_text(public_hex + "\n", encoding="utf-8")
    return receipt_path, key_path


def run(capsys, receipt_path, key_path, *extra) -> tuple[int, dict]:
    code = cli.main(["--receipt", str(receipt_path), "--public-key", str(key_path), "--json", *extra])
    out = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    return code, out


def test_the_classical_profile_verifies_an_ed25519_receipt(tmp_path, capsys) -> None:
    key, public = ed25519_key()
    document = receipt(cli.ED25519_V1, "Ed25519", key.sign, public.hex())
    code, out = run(capsys, *write(tmp_path, document, public.hex()))
    assert out["final_verdict"] == "PASS", out
    assert code == 0
    assert out["signature_quantum_safe"] is False


def test_the_classical_profile_refuses_a_post_quantum_signature(tmp_path, capsys) -> None:
    """The table works in both directions: a schema admits a set, not a floor."""
    key, public = ed25519_key()
    document = receipt(cli.ED25519_V1, "ML-DSA-87", key.sign, public.hex())
    code, out = run(capsys, *write(tmp_path, document, public.hex()))
    assert out["final_verdict"] == "FAIL"
    assert any("not admitted by nti.receipt.ed25519/1" in item for item in out["failures"])


def test_an_ed25519_signature_under_a_post_quantum_schema_is_a_definite_failure(tmp_path, capsys) -> None:
    key, public = ed25519_key()
    document = receipt(cli.V4, "Ed25519", key.sign, public.hex())
    code, out = run(capsys, *write(tmp_path, document, public.hex()))
    assert code == 1
    assert out["integrity_verdict"] == "FAIL"
    assert any("different claim, not a weaker pass" in item for item in out["failures"])


def test_an_unknown_algorithm_stays_inconclusive(tmp_path, capsys) -> None:
    """Not implemented is not the same as not admitted: the tool cannot judge."""
    key, public = ed25519_key()
    document = receipt(cli.ED25519_V1, "Falcon-1024", key.sign, public.hex())
    code, out = run(capsys, *write(tmp_path, document, public.hex()))
    assert code == 2
    assert out["final_verdict"] == "INCONCLUSIVE"
    assert any("is not one this tool can check" in item for item in out["undecidable"])


def test_a_key_of_the_wrong_length_is_a_failure_not_a_crash(tmp_path, capsys) -> None:
    key, public = ed25519_key()
    document = receipt(cli.ED25519_V1, "Ed25519", key.sign, public.hex())
    receipt_path, _ = write(tmp_path, document, public.hex())
    wrong = tmp_path / "wrong.pub"
    wrong.write_text("00" * 2592 + "\n", encoding="utf-8")
    code, out = run(capsys, receipt_path, wrong)
    assert code == 1
    assert any("does not verify" in item for item in out["failures"])


def test_a_signature_over_different_bytes_does_not_verify(tmp_path, capsys) -> None:
    key, public = ed25519_key()
    document = receipt(cli.ED25519_V1, "Ed25519", key.sign, public.hex())
    document["decision"] = "Deny"  # the body changes, the signature does not
    code, out = run(capsys, *write(tmp_path, document, public.hex()))
    assert code == 1
    assert any("merkle root" in item or "does not verify" in item for item in out["failures"])


def test_the_raw_signature_path_accepts_ed25519(tmp_path, capsys) -> None:
    key, public = ed25519_key()
    message = tmp_path / "message.bin"
    message.write_bytes(b"hello")
    signature = tmp_path / "signature.bin"
    signature.write_bytes(key.sign(b"hello"))
    public_path = tmp_path / "key.pub"
    public_path.write_text(public.hex() + "\n", encoding="utf-8")
    code = cli.main(
        ["--alg", "Ed25519", "--public-key", str(public_path), "--message", str(message),
         "--signature", str(signature), "--json"]
    )
    out = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert code == 0 and out["verified"] is True and out["algorithm"] == "Ed25519"


def test_the_signer_key_id_is_checked_when_the_caller_supplies_one(tmp_path, capsys) -> None:
    key, public = ed25519_key()
    key_id = "sha256:" + sha256_hex(public)
    document = receipt(cli.ED25519_V1, "Ed25519", key.sign, public.hex(), key_id=key_id)
    receipt_path, key_path = write(tmp_path, document, public.hex())
    code, out = run(capsys, receipt_path, key_path, "--signer-key-id", key_id)
    assert code == 0
    assert out["claims"]["dimensions"]["signer_identity"]["state"] == "established"

    code, out = run(capsys, receipt_path, key_path, "--signer-key-id", "sha256:" + "0" * 64)
    assert code == 1
    assert out["claims"]["dimensions"]["signer_identity"]["state"] == "contradicted"
