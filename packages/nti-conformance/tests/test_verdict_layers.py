"""Two layers, reported apart, so a reader can see which one refused.

The failure this file pins: a receipt that is intact but does not say enough
about its status. The bytes verify, the root recomputes, and the claim still
cannot be adjudicated. A verifier that collapses that into one verdict cannot
tell a reader whether the document is wrong or the evidence is missing, and the
two call for different actions.

The fixtures are the pinned nti.wimse.interop/2 receipts, copied unchanged with
their expected verdicts in cases.json, so the expectations are fixed by the
receipts and not by this package.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from nti_conformance import cli

FIXTURES = Path(__file__).parent / "fixtures"
V2 = FIXTURES / "v2"
KEY = V2 / "WIMSE-V2-EX-01.pub"
CASES = json.loads((V2 / "cases.json").read_text(encoding="utf-8"))


def run(capsys, *argv) -> tuple[int, dict]:
    code = cli.main([*argv, "--json"])
    return code, json.loads(capsys.readouterr().out)


def check(capsys, name: str, *extra) -> tuple[int, dict]:
    return run(capsys, "--receipt", str(V2 / f"{name}.json"), "--public-key", str(KEY), *extra)


@pytest.mark.parametrize("name", sorted(CASES))
def test_every_pinned_case_matches_its_expected_verdicts(name, capsys):
    """One table, two layers, three verdicts, and the exit code that follows."""
    want = CASES[name]
    code, out = check(capsys, name)
    assert out["integrity_verdict"] == want["integrity_verdict"], out["integrity"]
    assert out["authority_verdict"] == want["authority_verdict"], out["authority"]
    assert out["final_verdict"] == want["final_verdict"]
    assert code == want["exit"]
    assert out["exit_code"] == want["exit"]


def test_a_clean_receipt_passes_both_layers(capsys):
    code, out = check(capsys, "receipt-v2-clean")
    assert (out["integrity_verdict"], out["authority_verdict"], out["final_verdict"]) == (
        "PASS",
        "PASS",
        "PASS",
    )
    assert code == cli.EXIT_VERIFIED


def test_missing_source_version_is_intact_and_unadjudicable(capsys):
    """The signature covers what is there, so the bytes are fine. The status
    answer does not say which version answered, so the claim is not."""
    code, out = check(capsys, "receipt-v2-no-source-version")
    assert out["integrity_verdict"] == "PASS"
    assert out["authority_verdict"] == "INCONCLUSIVE"
    assert out["final_verdict"] == "INCONCLUSIVE"
    assert code == cli.EXIT_INCONCLUSIVE
    assert "source_version" in " ".join(out["authority"]["undecidable"])


def test_missing_response_digest_is_intact_and_unadjudicable(capsys):
    code, out = check(capsys, "receipt-v2-no-response-digest")
    assert out["integrity_verdict"] == "PASS"
    assert out["authority_verdict"] == "INCONCLUSIVE"
    assert code == cli.EXIT_INCONCLUSIVE
    assert "response_digest" in " ".join(out["authority"]["undecidable"])


def test_a_stale_status_read_does_not_pass(capsys):
    code, out = check(capsys, "receipt-v2-stale-status")
    assert out["integrity_verdict"] == "PASS"
    assert out["authority_verdict"] == "INCONCLUSIVE"
    assert code == cli.EXIT_INCONCLUSIVE
    assert "freshness window" in " ".join(out["authority"]["undecidable"])


def test_the_freshness_window_can_be_widened_explicitly(capsys):
    """The window is a policy number, so it is a flag and not a constant that
    only the tool's author can change."""
    code, out = check(capsys, "receipt-v2-stale-status", "--max-status-age", "7200")
    assert out["authority_verdict"] == "PASS"
    assert code == cli.EXIT_VERIFIED


def test_a_swapped_key_identifier_fails_integrity(capsys):
    """signing_key_id is slot 5. Renaming the key changes the root, breaks the
    signature, and disagrees with the key that was actually supplied."""
    code, out = check(capsys, "receipt-v2-swapped-key-id")
    assert out["integrity_verdict"] == "FAIL"
    assert out["final_verdict"] == "FAIL"
    assert code == cli.EXIT_REJECTED
    joined = " ".join(out["integrity"]["failures"])
    assert "merkle root" in joined
    assert "signing_key_id" in joined


def test_a_swapped_capability_reference_fails_integrity(capsys):
    """capability_token_ref is inside action, slot 1. Re-pointing the grant
    changes the root."""
    code, out = check(capsys, "receipt-v2-swapped-capability")
    assert out["integrity_verdict"] == "FAIL"
    assert code == cli.EXIT_REJECTED
    assert "merkle root" in " ".join(out["integrity"]["failures"])


def test_revision_two_has_five_leaves_and_revision_one_has_four():
    """The recipe changed, so the revisions cannot be checked with each other's
    slot list. This is the assertion that keeps that true."""
    clean = json.loads((V2 / "receipt-v2-clean.json").read_text(encoding="utf-8"))
    v1 = json.loads((FIXTURES / "WIMSE-EX-01-execution-observed.json").read_text(encoding="utf-8"))
    assert len(cli.wimse_leaves(clean, cli.PROFILE_WIMSE_V2)) == 5
    assert len(cli.wimse_leaves(v1, cli.PROFILE_WIMSE_V1)) == 4
    assert cli.merkle_root(cli.wimse_leaves(clean, cli.PROFILE_WIMSE_V2)) == clean["merkle_root"]
    assert cli.merkle_root(cli.wimse_leaves(v1, cli.PROFILE_WIMSE_V1)) == v1["merkle_root"]


def test_a_receipt_is_only_checked_under_the_revision_it_names(capsys):
    code, out = run(
        capsys,
        "--receipt",
        str(V2 / "receipt-v2-clean.json"),
        "--public-key",
        str(KEY),
        "--profile",
        cli.PROFILE_WIMSE_V1,
    )
    assert out["final_verdict"] == "INCONCLUSIVE"
    assert code == cli.EXIT_INCONCLUSIVE
    assert "different Merkle recipes" in " ".join(out["undecidable"])


def test_the_text_output_names_both_layers(capsys):
    """A reader looking at a terminal has to see which layer refused, not just
    that something did."""
    code = cli.main(
        ["--receipt", str(V2 / "receipt-v2-no-source-version.json"), "--public-key", str(KEY)]
    )
    text = capsys.readouterr().out
    assert code == cli.EXIT_INCONCLUSIVE
    assert "integrity: PASS" in text
    assert "authority: INCONCLUSIVE" in text
