"""Domain two: a valid signature is not an authorisation.

The central assertion is negative: no arrangement of the receipt alone produces
an authorization PASS. Everything else checks that the binding fails in the
place it should, rather than merely failing somewhere.
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

EXAMPLE = Path(__file__).resolve().parents[2] / "examples" / "agent-to-agent-delegation"


def run(script, *args):
    return subprocess.run(
        [sys.executable, script, *args], cwd=EXAMPLE, capture_output=True, text=True, timeout=900
    )


def verify(bundle, *extra, state=None):
    # Each call gets its own replay memory unless a test asks for a shared one,
    # so a verification made by an earlier test cannot make this one a replay.
    state = state or str(Path(tempfile.mkdtemp()) / "replay.json")
    completed = run(
        "verify_execution.py", "--bundle", str(EXAMPLE / "run" / "evidence" / bundle),
        "--json", "--replay-state", state, *extra
    )
    assert completed.stdout.strip().startswith("{"), completed.stdout + completed.stderr
    return json.loads(completed.stdout)


@pytest.fixture(scope="module")
def demonstrated():
    completed = run("demo.py")
    assert completed.returncode == 0, completed.stdout + completed.stderr
    return completed.stdout


def test_the_demonstration_agrees_with_its_own_expected_verdicts(demonstrated):
    assert "all cases behaved as expected" in demonstrated


def test_a_bound_delegation_passes_with_an_authorization_layer(demonstrated):
    payload = verify("bound.bundle.json")
    assert payload["final_verdict"] == "PASS"
    assert payload["layers"]["authorization"]["verdict"] == "PASS"
    assert payload["layers"]["delegation"]["verdict"] == "PASS"
    assert payload["layers"]["authorization"]["detail"]["authorization_id"].startswith("sha256:")


def test_a_receipt_without_an_authority_is_inconclusive_never_pass(demonstrated):
    """The gap, stated as a test: no authorisation, no authorisation PASS."""
    payload = verify("without-authorization.refusal.json")
    assert payload["final_verdict"] == "INCONCLUSIVE"
    assert payload["final_verdict"] != "PASS"
    assert "no_authorization_presented" in payload["layers"]["execution_evidence"]["detail"]["why"]


def test_the_verifier_refuses_to_grant_authorization_from_a_signature_alone(tmp_path):
    """Called directly, with a genuine receipt and no authority presented."""
    sys.path.insert(0, str(EXAMPLE.parents[1] / "packages" / "nti-three-domain"))
    from ube_foundation import PqcKeyPair

    from nti_domain import receipts, trust
    from nti_domain import verify as verify_module

    key = PqcKeyPair()
    receipt = receipts.build(
        action=receipts.action(
            actor="agent:executor@org:alpha", capability_id="contract:supply",
            capability_token_ref="dlg-1", effect={"units": 1}, signer_id="org:alpha",
        ),
        decision="Allow",
        observed_status=receipts.observed_status(
            reported_mode="policy_constant", reason_code="executed", source_id="s",
            response={}, recorded_at="2026-12-22T08:01:00Z",
        ),
        signing_key=key,
        receipt_id="rcpt-auth-gap",
        issued_at="2026-12-22T08:01:00Z",
    )
    path = tmp_path / "r.json"
    path.write_text(json.dumps(receipt), encoding="utf-8")
    store = trust.validate({
        "schema": trust.SCHEMA,
        "policy_id": "p",
        "issuers": [{"issuer_id": "org:alpha", "keys": [{
            "key_id": receipts.key_id_of(key),
            "public_key": key.public_key_hex(),
            "status": "active",
        }]}],
    })

    without = verify_module.verify_receipt(
        receipt_path=path,
        trust_store=store,
        domain="agent-to-agent",
        authorization_request={
            "authorizations": None,
            "signers": [{"name": "x", "key_id": "sha256:" + "0" * 64, "public_key": ""}],
            "principal": "agent:executor@org:alpha",
            "contract_id": "contract:supply",
            "arguments": {"units": 1},
            "now_ms": 1766400000000,
        },
    )
    assert without.layer("integrity").verdict == "PASS"
    assert without.layer("authorization").verdict == "INCONCLUSIVE"
    assert without.final == "INCONCLUSIVE"


def test_executing_beyond_the_authority_fails_at_four_layers(demonstrated):
    payload = verify("beyond-authority.bundle.json")
    assert payload["final_verdict"] == "FAIL"
    assert payload["layers"]["authorization"]["verdict"] == "FAIL"
    assert payload["layers"]["delegation"]["verdict"] == "FAIL"
    assert payload["layers"]["effect_binding"]["verdict"] == "FAIL"
    assert payload["layers"]["integrity"]["verdict"] == "FAIL"


def test_a_delegation_verified_after_it_expired_fails(demonstrated):
    payload = verify("bound.bundle.json", "--now-ms", "1766407200000")
    assert payload["final_verdict"] == "FAIL"
    assert payload["layers"]["delegation_scope"]["verdict"] == "FAIL"
    assert "delegation_expired" in payload["layers"]["delegation_scope"]["reasons"][0]


def test_an_altered_authorization_signature_fails(demonstrated):
    payload = verify("forged.bundle.json")
    assert payload["final_verdict"] == "FAIL"
    assert payload["layers"]["authorization"]["verdict"] == "FAIL"
    assert "not_signed" in payload["layers"]["authorization"]["reasons"][0]


def test_a_two_step_chain_passes(demonstrated):
    payload = verify("multistep.bundle.json")
    assert payload["final_verdict"] == "PASS"
    assert payload["layers"]["delegation"]["detail"]["parent"] == "dlg-2026-12-22-0006"


def test_a_child_that_widens_its_parent_never_executes(demonstrated):
    payload = verify("chain-too-wide.refusal.json")
    assert payload["final_verdict"] == "INCONCLUSIVE"
    why = payload["layers"]["execution_evidence"]["detail"]["why"]
    assert why == "child_delegation_wider_than_parent"


def test_the_delegate_refuses_before_it_acts(demonstrated):
    """A refusal must not come with a receipt: nothing was done, so nothing is signed."""
    refusal = json.loads(
        (EXAMPLE / "run" / "evidence" / "expired.refusal.json").read_text(encoding="utf-8")
    )
    assert refusal["executed"] is False
    assert refusal["why"] == "delegation_expired"
    assert not (EXAMPLE / "run" / "evidence" / "expired.bundle.json").exists()


def test_a_signed_delegation_records_the_signer(demonstrated):
    payload = verify("bound.bundle.json")
    assert payload["layers"]["delegation_signature"]["verdict"] == "PASS"
    assert payload["layers"]["delegation_signature"]["detail"]["key_id"].startswith("sha256:")
    assert payload["layers"]["delegation_signature"]["detail"]["schema"] == "nti.delegation/2"


def test_an_unsigned_delegation_never_executes(demonstrated):
    """A permission nobody signed is a permission nobody granted."""
    payload = verify("unsigned-delegation.refusal.json")
    assert payload["final_verdict"] == "INCONCLUSIVE"
    assert payload["evidence"]["effect"]["status"] == "not_executed"


def test_a_delegation_widened_after_signing_fails_even_with_a_valid_receipt(demonstrated):
    """The receipt is genuine, the authorisation is genuine, the delegation is not."""
    payload = verify("tampered-delegation.bundle.json")
    assert payload["final_verdict"] == "FAIL"
    assert payload["layers"]["delegation_signature"]["verdict"] == "FAIL"
    assert "delegation_signature_does_not_verify" in payload["layers"]["delegation_signature"]["reasons"][0]


def test_a_receiver_without_the_delegation_signers_refuses_the_evidence(tmp_path, demonstrated):
    """Standing comes from the receiver's list, not from the document's claim."""
    policy = EXAMPLE / "run" / "policy" / "delegation-signers.json"
    assert policy.exists()
    document = json.loads(policy.read_text(encoding="utf-8"))
    assert document["schema"] == "nti.delegation.signers/1"
    assert len(document["signers"]) == 1
