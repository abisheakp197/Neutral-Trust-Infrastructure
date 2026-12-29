"""The verifier is the product; these tests hold it to its own contract.

Each case states what a third party needs to be able to tell apart: a receipt
that verifies, one that was altered, and one whose shape this tool cannot read
and therefore must not judge.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO / "integrations" / "agentic-datacenter"))

import nti_receipt  # noqa: E402
import ube_foundation as nti  # noqa: E402
from nti_conformance import cli  # noqa: E402

ACTION = {
    "actor": "agent:browser-01@org:example-lab",
    "signer_id": "org:example-lab",
    "capability_id": "contract:expense-approval",
    "capability_token_ref": "del-7f3a91",
    "payload_hash": "a" * 64,
}
STATUS = {
    "reported_mode": "policy_constant",
    "reason_code": "active",
    "source_id": "policy:nti-test",
    # A status answer that names a source has a response to digest. Leaving this
    # null is the shape the authority layer now refuses, and a separate test
    # covers that.
    "response_digest": "b" * 64,
    "revoked_at": None,
    "recorded_at": "2026-12-07T09:15:00Z",
}


@pytest.fixture(scope="module")
def key() -> nti.PqcKeyPair:
    return nti.PqcKeyPair()


@pytest.fixture(scope="module")
def pub_hex(key) -> str:
    return key.public_key_hex()


def write(tmp_path: Path, receipt: dict, pub_hex: str) -> tuple[Path, Path]:
    receipt_path = tmp_path / "receipt.json"
    receipt_path.write_text(json.dumps(receipt), encoding="utf-8")
    key_path = tmp_path / "receipt.pub"
    key_path.write_text(pub_hex, encoding="utf-8")
    return receipt_path, key_path


def run(tmp_path: Path, receipt: dict, pub_hex: str, capsys) -> tuple[int, dict]:
    receipt_path, key_path = write(tmp_path, receipt, pub_hex)
    code = cli.main(["--receipt", str(receipt_path), "--public-key", str(key_path), "--json"])
    return code, json.loads(capsys.readouterr().out)


def v4(key, **overrides) -> dict:
    fields = dict(
        action=dict(ACTION),
        decision="Allow",
        observed_status=dict(STATUS),
        signing_key=key,
        receipt_id="r-0001",
        issued_at="2026-12-07T09:15:02Z",
    )
    fields.update(overrides)
    return nti_receipt.build_v4(**fields)


def test_a_sound_receipt_passes_and_names_the_operator(tmp_path, key, pub_hex, capsys):
    code, out = run(tmp_path, v4(key), pub_hex, capsys)
    assert code == cli.EXIT_VERIFIED
    assert out["evidence_verdict"] == "PASS"
    assert out["operator_binding"]["same_operator"] is True
    assert out["operator_binding"]["signer_id"] == "org:example-lab"


def test_an_actor_without_an_operator_leaves_the_question_open(tmp_path, key, pub_hex, capsys):
    """A name is not an operator. Inferring one would turn an unanswerable
    question into a confident wrong answer."""
    receipt = v4(key, action={**ACTION, "actor": "browser-01"})
    code, out = run(tmp_path, receipt, pub_hex, capsys)
    assert code == cli.EXIT_VERIFIED
    assert out["operator_binding"]["same_operator"] is None
    assert out["operator_binding"]["actor_operator"] is None


def test_a_changed_decision_is_rejected_twice_over(tmp_path, key, pub_hex, capsys):
    receipt = v4(key)
    receipt["decision"] = "Deny"
    code, out = run(tmp_path, receipt, pub_hex, capsys)
    assert code == cli.EXIT_REJECTED
    assert out["evidence_verdict"] == "FAIL"
    joined = " ".join(out["failures"])
    assert "merkle root" in joined and "signature" in joined


def test_a_changed_diagnostic_fails_the_signature_not_the_root(tmp_path, key, pub_hex, capsys):
    """diagnostics sits outside the Merkle root on purpose: the root stays
    recomputable, and the signature is what makes the chain uneditable."""
    receipt = v4(key)
    receipt["diagnostics"] = {
        "links": [{"token_id": "del-7f3a91", "status": "active"}],
        "authority_status": "valid",
        "cascade_complete": True,
    }
    # Recompute the root so it is right for the tampered body: only the
    # signature can catch this edit, and it must.
    leaves = nti_receipt.v4_leaves(
        receipt["action"],
        receipt["decision"],
        receipt["observed_status"],
        receipt["receipt_id"],
        receipt["issued_at"],
    )
    receipt["merkle_root"] = nti_receipt.merkle_root(leaves)
    code, out = run(tmp_path, receipt, pub_hex, capsys)
    assert code == cli.EXIT_REJECTED
    assert out["evidence_verdict"] == "FAIL"
    assert all("merkle root" not in f for f in out["failures"])
    assert any("signature" in f for f in out["failures"])


def write_raw(tmp_path: Path, text: str, pub_hex: str) -> tuple[Path, Path]:
    receipt_path = tmp_path / "raw.json"
    receipt_path.write_text(text, encoding="utf-8")
    key_path = tmp_path / "raw.pub"
    key_path.write_text(pub_hex, encoding="utf-8")
    return receipt_path, key_path


def test_a_duplicate_decision_key_is_refused_not_passed(tmp_path, key, pub_hex, capsys):
    """The bypass: the attacker's value first, the signed value second.

    `json.loads` keeps the last, so before the fix this file verified as the
    receipt it claims to be, and any reader that keeps the first saw a different
    decision in the same bytes. The file is refused, and not with a verdict.
    """
    receipt = v4(key)
    text = json.dumps(receipt)
    duplicated = '{"decision": "Deny", ' + text[1:]
    receipt_path, key_path = write_raw(tmp_path, duplicated, pub_hex)

    code = cli.main(["--receipt", str(receipt_path), "--public-key", str(key_path)])
    captured = capsys.readouterr()
    assert code == cli.EXIT_MALFORMED
    assert code not in (cli.EXIT_VERIFIED, cli.EXIT_REJECTED, cli.EXIT_INCONCLUSIVE)
    assert "duplicate_key" in captured.err
    assert '"decision"' in captured.err
    assert "PASS" not in captured.out and "PASS" not in captured.err


def test_a_duplicate_at_another_top_level_key_is_refused(tmp_path, key, pub_hex, capsys):
    receipt = v4(key)
    text = json.dumps(receipt)
    duplicated = '{"receipt_id": "r-attacker", ' + text[1:]
    receipt_path, key_path = write_raw(tmp_path, duplicated, pub_hex)

    code = cli.main(["--receipt", str(receipt_path), "--public-key", str(key_path), "--json"])
    captured = capsys.readouterr()
    assert code == cli.EXIT_MALFORMED
    assert json.loads(captured.out)["error"] == "duplicate_key"
    assert json.loads(captured.out)["key"] == "receipt_id"


def test_the_same_receipt_without_the_duplicate_still_passes(tmp_path, key, pub_hex, capsys):
    """The vector is a valid receipt plus one injected duplicate, nothing else."""
    receipt = v4(key)
    receipt_path, key_path = write_raw(tmp_path, json.dumps(receipt), pub_hex)
    code = cli.main(["--receipt", str(receipt_path), "--public-key", str(key_path)])
    capsys.readouterr()
    assert code == cli.EXIT_VERIFIED


def test_a_trust_store_with_a_duplicate_key_is_refused(tmp_path, key, pub_hex, capsys):
    receipt = v4(key)
    receipt_path, key_path = write(tmp_path, receipt, pub_hex)
    store = tmp_path / "trust.json"
    store.write_text(
        '{"schema": "nti.trust.accepted-logs/1", "logs": {}, "logs": {}}', encoding="utf-8")
    code = cli.main(["--receipt", str(receipt_path), "--public-key", str(key_path),
                     "--mode", "high-assurance", "--trust-store", str(store)])
    captured = capsys.readouterr()
    assert code == cli.EXIT_MALFORMED
    assert "duplicate_key" in captured.err


def test_a_receipt_without_signer_id_is_inconclusive_not_failed(tmp_path, key, pub_hex, capsys):
    receipt = v4(key)
    receipt["action"].pop("signer_id")
    code, out = run(tmp_path, receipt, pub_hex, capsys)
    assert code == cli.EXIT_INCONCLUSIVE
    assert out["evidence_verdict"] == "INCONCLUSIVE"
    assert out["failures"] == []
    assert "signer_id" in out["undecidable"][0]


def test_an_unknown_schema_is_inconclusive(tmp_path, key, pub_hex, capsys):
    receipt = v4(key)
    receipt["schema"] = "nti.receipt.pq/9"
    code, out = run(tmp_path, receipt, pub_hex, capsys)
    assert code == cli.EXIT_INCONCLUSIVE
    assert out["evidence_verdict"] == "INCONCLUSIVE"


def test_a_v3_receipt_still_verifies_under_its_own_shape(tmp_path, key, pub_hex, capsys):
    receipt = nti_receipt.build(
        request={"step": 1},
        nti_request={
            "id": "r1",
            "actor": "agent:browser-01@org:example-lab",
            "capability": "contract:expense-approval",
            "action": "execute",
        },
        nti_response={"decision": "Allow", "reason": "granted"},
        decision={"schema": "nti.decision/1", "verdict": "ALLOW", "reasons": ["granted"]},
        signing_key=key,
        correlation_id="r1",
    )
    code, out = run(tmp_path, receipt, pub_hex, capsys)
    assert out["schema"] == "nti.receipt.pq/3"
    assert code == cli.EXIT_VERIFIED
    assert out["evidence_verdict"] == "PASS"
    # A /3 receipt carries no status block, so the authority layer has nothing to
    # answer. Three words are in play and only one of them is honest here: NOT
    # EVALUATED would report every signature-only receipt as inconclusive, and
    # PASS would claim an answer to a question the receipt never asked.
    assert out["authority_applicable"] is False
    assert out["authority_verdict"] == cli.NOT_APPLICABLE
    assert out["final_verdict"] == "PASS"
