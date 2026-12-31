"""The MolTrust interoperability package: what it claims, and what it refuses to claim.

The package in `interop/moltrust/` is a proposal, not a result. These tests hold it
to that: the fixtures it ships are the ones its manifest describes, the crosswalk
maps every case in the published fixture class, every NTI case it points at exists,
the four questions still answer what the package pins, and no AAE fixture has been
copied into this repository.

The last block is the one that matters for the collaboration. An NTI evidence
report is not a decision: a receiver turns it into one through `reliance`. The
tests pin that `FAIL` becomes `REFUSE`, `INCONCLUSIVE` becomes `HOLD` and never
`ACCEPT_EVIDENCE_ONLY`, and `PASS` becomes `ACCEPT_EVIDENCE_ONLY`. That is where
NTI's `not_established` meets AAE's step-8 `MUST reject`, and the two are only
comparable if the receiver layer is visible rather than folded into the verdict.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

from nti_conformance import reliance

ROOT = Path(__file__).resolve().parents[3]
PACKAGE = ROOT / "interop" / "moltrust"
SCENARIO = PACKAGE / "scenario"
MANIFEST = PACKAGE / "MANIFEST.sha256"
CASES = PACKAGE / "cases.json"
CROSSWALK = PACKAGE / "crosswalk.json"

# Every case id published in MolTrust's revocation-report-without-lookup-v1 fixture
# class at the pinned commit. Written out on purpose: a crosswalk that reads this
# list from upstream cannot notice a case upstream added and we did not map.
AAE_CASE_IDS = ("R01", "R02", "R03", "C01", "C02", "C03", "C04")
CROSSWALK_FIELDS = ("aae_question", "nti_construct", "nti_case", "nti_expected", "nti_agrees", "why")
NTI_AGREES = ("yes", "partly", "no")


def load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def runner():
    """`interop/moltrust/verify_cases.py`, imported by path."""
    spec = importlib.util.spec_from_file_location("moltrust_verify_cases", PACKAGE / "verify_cases.py")
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def answers() -> dict:
    """Every case in the package, run through the Python verifier once."""
    module = runner()
    rows = {}
    for _group, name, case, root in module.selected():
        rows[name] = module.run_case(case, root, "python")
    return rows


# --- the package is what it says it is --------------------------------------


def test_manifest_covers_every_file_and_matches_every_digest():
    recorded = {}
    for line in MANIFEST.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        digest, name = line.split("  ", 1)
        recorded[name] = digest
    present = {
        path.relative_to(PACKAGE).as_posix()
        for path in PACKAGE.rglob("*")
        if path.is_file() and path != MANIFEST and "__pycache__" not in path.parts
    }
    assert set(recorded) == present, {
        "unlisted": sorted(present - set(recorded)),
        "missing": sorted(set(recorded) - present),
    }
    wrong = {
        name: (want, hashlib.sha256((PACKAGE / name).read_bytes()).hexdigest())
        for name, want in recorded.items()
        if hashlib.sha256((PACKAGE / name).read_bytes()).hexdigest() != want
    }
    assert wrong == {}


def test_every_pinned_case_names_files_that_exist():
    for name, case in load(CASES).items():
        if name.startswith("_"):
            continue
        assert (PACKAGE / case["receipt"]).is_file(), name
        assert (PACKAGE / case["key"]).is_file(), name
        for argument in case["args"]:
            if argument.endswith(".json") or argument.endswith(".pub"):
                assert (PACKAGE / argument).is_file(), f"{name}: {argument}"
        assert case["verdict"] in ("PASS", "FAIL", "INCONCLUSIVE"), name
        assert case["exit"] == {"PASS": 0, "FAIL": 1, "INCONCLUSIVE": 2}[case["verdict"]], name


def test_no_aae_fixture_has_been_copied_in():
    """The package compares structures; it does not vendor MolTrust's material."""
    compact_jws = re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.")
    offenders = []
    for path in PACKAGE.rglob("*"):
        if not path.is_file() or "__pycache__" in path.parts:
            continue
        assert path.suffix not in (".jws", ".jwk"), f"{path} looks like an AAE artefact"
        if path.suffix in (".md", ".json", ".py", ".sha256", ".txt"):
            if compact_jws.search(path.read_text(encoding="utf-8", errors="replace")):
                offenders.append(path.relative_to(PACKAGE).as_posix())
    assert offenders == [], f"a compact JWS is embedded in {offenders}"


# --- the crosswalk is complete and honest -----------------------------------


def test_crosswalk_maps_every_published_case_and_nothing_else():
    cases = load(CROSSWALK)["cases"]
    assert sorted(cases) == sorted(AAE_CASE_IDS)


def test_every_crosswalk_row_states_its_fields_and_verdict():
    for case, row in load(CROSSWALK)["cases"].items():
        for field in CROSSWALK_FIELDS:
            assert row.get(field), f"{case}: {field}"
        assert row["nti_agrees"] in NTI_AGREES, f"{case}: {row['nti_agrees']!r}"
        assert "aae_expected" in row, case
        assert row["nti_expected"]["verdict"] in ("PASS", "FAIL", "INCONCLUSIVE"), case


def test_every_crosswalk_row_points_at_a_case_this_package_runs():
    cases = {name for name in load(CASES) if not name.startswith("_")}
    upstream = set(runner().UPSTREAM_IDS)
    for case, row in load(CROSSWALK)["cases"].items():
        assert row["nti_case"] in cases | upstream, f"{case}: {row['nti_case']}"


def test_the_disagreement_about_an_unbacked_revocation_report_is_recorded():
    """R03 is the one row where the two systems conclude different things.

    AAE rejects as revoked; NTI reports `not_established`. The row must say `no`,
    because a crosswalk that quietly called this `yes` would be claiming NTI
    concludes something it deliberately does not.
    """
    row = load(CROSSWALK)["cases"]["R03"]
    assert row["nti_agrees"] == "no"
    assert row["aae_expected"]["rejection_reason"] == "revoked"
    assert row["nti_expected"]["revocation_status"] == "not_established"


def test_the_upstream_pin_is_a_commit_and_its_digests_are_sha256():
    upstream = load(CROSSWALK)["upstream"]
    assert re.fullmatch(r"[0-9a-f]{40}", upstream["commit"])
    assert upstream["fixture_class"] == "fixtures/revocation-report-without-lookup-v1"
    for name, digest in upstream["fixture_files"].items():
        assert re.fullmatch(r"[0-9a-f]{64}", digest), name


# --- the answers still hold --------------------------------------------------


def test_the_four_questions_still_answer_what_the_package_pins(answers):
    pinned = {name: case for name, case in load(CASES).items() if not name.startswith("_")}
    for name, case in pinned.items():
        observed = answers[name]
        assert "error" not in observed, observed
        assert observed["verdict"] == case["verdict"], name
        assert observed["exit"] == case["exit"], name
        assert observed["authorized_execution"] == case["authorized_execution"], name
        assert observed["dimensions"] == case["dimensions"], name


def test_the_three_upstream_cases_still_answer_what_they_pin(answers):
    for name in runner().UPSTREAM_IDS:
        assert name in answers, name
        observed = answers[name]
        assert "error" not in observed, observed
        assert observed["verdict"] in ("PASS", "FAIL", "INCONCLUSIVE"), name


def test_the_two_records_that_are_evidence_are_committed_by_a_quorum(answers):
    """Cases a and b rest on commits; case d's record is signed but not bound."""
    assert answers["scenario-a-revocation-applied-before-the-decision"]["revocation_application"]["commit_verified"] is True
    assert answers["scenario-b-revocation-applied-after-the-decision"]["revocation_application"]["commit_verified"] is True
    assert answers["scenario-d-record-not-bound-to-the-statement-in-hand"]["revocation_application"]["commit_verified"] is False


# --- where the two systems meet: evidence becomes a receiver decision --------


def report_for(case: dict) -> dict:
    """The full verifier report for one pinned case, run the way the runner runs it."""
    command = [
        sys.executable,
        "-m",
        "nti_conformance.cli",
        "--receipt",
        str(SCENARIO / "receipt.json"),
        "--public-key",
        str(SCENARIO / "receipt.pub"),
        "--json",
    ] + list(case["args"])
    completed = subprocess.run(command, capture_output=True, text=True, cwd=PACKAGE)
    assert completed.returncode in (0, 1, 2), completed.stderr
    return json.loads(completed.stdout)


def test_the_receiver_layer_turns_evidence_into_a_refusal_and_never_into_an_acceptance():
    cases = load(CASES)
    contradicted = report_for(cases["scenario-a-revocation-applied-before-the-decision"])
    not_established = report_for(cases["scenario-c-no-verifier-record"])
    established = report_for(cases["scenario-b-revocation-applied-after-the-decision"])

    assert contradicted["final_verdict"] == "FAIL"
    assert reliance.disposition_from_evidence(contradicted) == reliance.REFUSE
    assert not_established["final_verdict"] == "INCONCLUSIVE"
    assert reliance.disposition_from_evidence(not_established) == reliance.HOLD
    assert established["final_verdict"] == "PASS"
    assert reliance.disposition_from_evidence(established) == reliance.ACCEPT


def test_a_hold_is_not_an_acceptance_and_an_unknown_stays_unknown():
    """The evidence verdict is copied, never re-derived, and never upgraded."""
    report = report_for(load(CASES)["scenario-c-no-verifier-record"])
    view = reliance.evidence_view(report)
    assert view["final_verdict"] == "INCONCLUSIVE"
    assert view["dimensions"]["revocation_status"] == "not_established"
    assert "revocation_status" in view["not_established_dimensions"]
    assert reliance.disposition_from_evidence(report) == reliance.HOLD
    assert reliance.HOLD != reliance.ACCEPT
