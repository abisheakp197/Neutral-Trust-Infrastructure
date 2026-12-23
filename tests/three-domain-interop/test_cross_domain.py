"""One protocol, three domains: the receipts have to be interchangeable objects.

Two failure modes this file exists to catch:

    a domain quietly inventing its own receipt shape
    a receipt from one domain being accepted as evidence in another

The second is the interesting one. Every domain produces `nti.receipt.pq/4`, so
the bytes are compatible by construction; what must not happen is a verifier
treating a compatible object as satisfying a requirement it does not satisfy.
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "packages" / "nti-three-domain"))

from nti_domain import receipts, transport, verify  # noqa: E402

ORG = REPO / "examples" / "organization-evidence-exchange"
AGENT = REPO / "examples" / "agent-to-agent-delegation"
MACHINE = REPO / "examples" / "machine-to-machine-reconciliation"


def receipt_from(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))["receipt"]


@pytest.fixture(scope="module")
def domain_receipts():
    """One genuine receipt per domain, produced by that domain's own scripts."""
    for example, script, args in (
        (ORG, "produce.py", ["--scenario", "all"]),
        (AGENT, "delegate.py", ["--scenario", "bound"]),
        (AGENT, "execute.py", ["--scenario", "bound"]),
        (MACHINE, "provider.py", ["--scenario", "all"]),
        (MACHINE, "meter.py", ["--scenario", "all"]),
    ):
        completed = subprocess.run(
            [sys.executable, script, *args], cwd=example, capture_output=True, text=True, timeout=900
        )
        assert completed.returncode == 0, completed.stderr
    return {
        "org-to-org": receipt_from(ORG / "run" / "bundles" / "clean.json"),
        "agent-to-agent": receipt_from(AGENT / "run" / "evidence" / "bound.bundle.json"),
        "machine-to-machine": receipt_from(MACHINE / "run" / "evidence" / "clean.bundle.json"),
    }


def test_every_domain_produces_the_same_receipt_schema(domain_receipts):
    schemas = {domain: receipt["schema"] for domain, receipt in domain_receipts.items()}
    assert set(schemas.values()) == {"nti.receipt.pq/4"}
    algorithms = {receipt["signature"]["alg"] for receipt in domain_receipts.values()}
    assert algorithms == {"ML-DSA-87"}
    for receipt in domain_receipts.values():
        assert set(receipt["action"]) == {
            "actor", "capability_id", "capability_token_ref", "payload_hash", "signer_id"
        }


def test_one_verifier_accepts_all_three(domain_receipts, tmp_path):
    """The same code path, the same verdicts, three different domains."""
    stores = {
        "org-to-org": ORG / "run" / "trust" / "org-beta-policy.json",
        "agent-to-agent": AGENT / "run" / "policy" / "approver-signers.json",
        "machine-to-machine": MACHINE / "run" / "state" / "provider-ledger.json",
    }
    assert all(path.exists() for path in stores.values())

    for domain, receipt in domain_receipts.items():
        path = tmp_path / f"{domain}.json"
        path.write_text(json.dumps(receipt), encoding="utf-8")
        # Verify with the key that signed it, through the independent verifier.
        key_hex = {
            "org-to-org": (ORG / "run" / "keys" / "org-alpha-2026.pub").read_text().strip(),
            "agent-to-agent": (AGENT / "run" / "keys" / "agent-executor.pub").read_text().strip(),
            "machine-to-machine": (MACHINE / "run" / "keys" / "provider-compute.pub").read_text().strip(),
        }[domain]
        report = verify.run_conformance(path, key_hex)
        assert report["integrity_verdict"] == "PASS", (domain, report)
        assert report["final_verdict"] == "PASS", (domain, report)


def test_a_machine_receipt_is_not_delegation_evidence(domain_receipts, tmp_path):
    """The bytes are compatible; the claim is not.

    A verifier asked to check a delegation binding on a machine receipt has no
    delegation to bind it to, and must say so rather than passing.
    """
    from nti_domain import delegation

    machine = domain_receipts["machine-to-machine"]
    with pytest.raises(delegation.DelegationError):
        delegation.parse(None)
    # Even a well formed delegation from another domain does not cover it.
    agent_delegation = json.loads(
        (AGENT / "run" / "delegations" / "bound.json").read_text(encoding="utf-8")
    )["delegation"]
    parsed = delegation.parse(agent_delegation)
    decision = delegation.bind_receipt(parsed, machine)
    assert decision.ok is False
    assert decision.why == delegation.UNKNOWN_DELEGATION


def test_an_org_receipt_is_not_machine_delivery_evidence(domain_receipts):
    """The reconciler recomputes the effect from its own request; an org receipt
    commits to something else, and the recomputation says so."""
    org = domain_receipts["org-to-org"]
    request = json.loads((MACHINE / "run" / "orders" / "clean.request.json").read_text(encoding="utf-8"))
    recomputed = receipts.digest_of_effect(
        {
            "request_id": request["request_id"],
            "request_digest": request["request_digest"],
            "output_digest": "0" * 64,
            "units": 2400,
        }
    )
    assert recomputed != org["action"]["payload_hash"]


def test_a_receipt_from_another_organization_is_not_trusted_by_default(domain_receipts, tmp_path):
    """Cross-domain confusion, caught by the trust store rather than by hope."""
    machine = domain_receipts["machine-to-machine"]
    path = tmp_path / "machine.json"
    path.write_text(json.dumps(machine), encoding="utf-8")
    org_policy = json.loads((ORG / "run" / "trust" / "org-beta-policy.json").read_text(encoding="utf-8"))
    result = verify.verify_receipt(
        receipt_path=path,
        trust_store=org_policy["trust_store"],
        domain="org-to-org",
    )
    assert result.final == "FAIL"
    assert result.layer("issuer_trust").verdict == "FAIL"


def test_the_bundle_envelope_rejects_an_unknown_domain(domain_receipts):
    with pytest.raises(transport.BundleError, match="is not one of"):
        transport.Bundle(
            domain="machine-economy",
            receipt=domain_receipts["org-to-org"],
            attachments={},
            created_at="2026-12-22T10:00:00Z",
            producer="org:alpha",
        )


@pytest.mark.parametrize("example,bundle", [
    (ORG, "run/bundles/clean.json"),
    (AGENT, "run/evidence/bound.bundle.json"),
    (MACHINE, "run/evidence/clean.bundle.json"),
])
def test_a_bundle_with_a_duplicate_json_key_is_malformed(example, bundle, tmp_path):
    text = (example / bundle).read_text(encoding="utf-8")
    duplicated = text.replace('"schema"', '"schema": "duplicate", "schema"', 1)
    target = tmp_path / "duplicated.json"
    target.write_text(duplicated, encoding="utf-8")
    with pytest.raises(transport.BundleError, match="twice"):
        transport.read(target)


def test_every_domain_uses_the_same_verification_vocabulary():
    assert verify.PASS == "PASS"
    assert verify.FAIL == "FAIL"
    assert verify.INCONCLUSIVE == "INCONCLUSIVE"
    assert verify.EXIT_VERIFIED == 0
    assert verify.EXIT_REJECTED == 1
    assert verify.EXIT_INCONCLUSIVE == 2
    # An unknown never outranks a failure, and never becomes a pass.
    assert verify.combine("PASS", "INCONCLUSIVE") == "INCONCLUSIVE"
    assert verify.combine("INCONCLUSIVE", "FAIL") == "FAIL"
    assert verify.combine("PASS", "PASS") == "PASS"
