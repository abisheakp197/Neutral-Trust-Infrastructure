"""A PASS is not automatically an authorization claim.

The WIMSE v3 baseline can establish that bytes are intact, attributable and
anchored while carrying no delegation, scope or revocation evidence. That is a
real PASS for the question it answers, and it must not be read as a statement
that the effect was authorised.
"""

from __future__ import annotations

import json
from pathlib import Path

from nti_conformance import cli

ROOT = Path(__file__).resolve().parents[3]
WIMSE = ROOT / "reports" / "evidence-packages" / "wimse-receiver-evaluation" / "fixtures" / "wimse-v3"


def test_anchored_wimse_pass_is_not_an_authorization_claim(capsys) -> None:
    code = cli.main([
        "--receipt", str(WIMSE / "receipt-v3-clean.json"),
        "--public-key", str(WIMSE / "WIMSE-V3-EX-01.pub"),
        "--trust-store", str(WIMSE / "trust-store.json"),
        "--anchor-state", str(WIMSE / "state-empty.json"),
        "--mode", "high-assurance",
        "--json",
    ])
    out = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert code == 0
    assert out["final_verdict"] == "PASS"
    assert out["authorization_status"] == "not_established"
    assert out["requires_authorized_execution"] is False
    assert out["claims"]["authorized_execution"] == "not_established"
    assert out["claims"]["dimensions"]["signer_identity"]["state"] == "not_established"


def test_text_output_says_the_pass_is_not_an_authorization_claim(capsys) -> None:
    code = cli.main([
        "--receipt", str(WIMSE / "receipt-v3-clean.json"),
        "--public-key", str(WIMSE / "WIMSE-V3-EX-01.pub"),
        "--trust-store", str(WIMSE / "trust-store.json"),
        "--anchor-state", str(WIMSE / "state-empty.json"),
        "--mode", "high-assurance",
    ])
    out = capsys.readouterr().out
    assert code == 0
    assert "PASS" in out
    assert "authorized execution: not_established" in out
    assert "NOT-AN-AUTHORIZATION-CLAIM" in out


def test_authorized_v7_pass_does_carry_the_claim(capsys) -> None:
    case = ROOT / "interop" / "authorization-v7-vectors" / "01-established"
    code = cli.main([
        "--receipt", str(case / "receipt.json"),
        "--public-key", str(case / "receipt.pub"),
        "--keyring", str(case / "keyring.json"),
        "--policy-file", str(case / "policy.json"),
        "--admission", str(case / "admission.json"),
        "--authority-state", str(case / "authority-state.json"),
        "--signer-key-id", "sha256:55338e648d9c57473ac2fd6ca28175d06486720e0d5f2deb9f9b8b5a881750bf",
        "--require-authorized-execution",
        "--json",
    ])
    out = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert code == 0
    assert out["final_verdict"] == "PASS"
    assert out["authorization_status"] == "established"
    assert out["claims"]["authorized_execution"] == "established"
