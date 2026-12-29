"""The dimension table in the draft and the values the verifier emits.

A specification that lists the answers a verifier may give is only useful if the
verifier gives those answers, and only if it gives no others. This file reads the
table out of the draft and holds it to the implementation in both directions:
nothing printed is missing from the table, and every value the table lists is
reachable from a receipt.

Both directions are needed. The first alone passes if the verifier prints
nothing; the second alone passes if the table and the code are wrong together.
"""

import json
import pathlib
import re
import subprocess
import sys

import pytest
from dilithium_py.ml_dsa import ML_DSA_87

from nti_conformance import authorization, cli, revocation_applied
from nti_conformance.canonical import (
    LEAF_PREFIX,
    NODE_PREFIX,
    canonical_bytes,
    merkle_root,
    sha256_hex,
)

ROOT = pathlib.Path(__file__).resolve().parents[3]
DRAFT = ROOT / "docs/ietf/draft-abisheak-nti-receipts-01.md"
VECTORS = ROOT / "interop/authorization-vectors"

ROW = re.compile(r"^\| `(\w+)` \| [^|]+ \| ([a-z_, ]+) \|$", re.MULTILINE)
EMITTED = re.compile(r"^\s+(established|contradicted|not_established|not_applicable) (\w+):", re.MULTILINE)

VALUES = {authorization.ESTABLISHED, authorization.CONTRADICTED,
          authorization.NOT_ESTABLISHED, authorization.NOT_APPLICABLE}


# The draft states two tables now: the eight questions `/5` and `/6` ask, and
# the thirteen `/7` asks. Each is checked against its own constant, so a row
# added to one does not silently satisfy the other.
V7_HEADING = "## The thirteen dimensions of /7"


def _rows(section: str, expected: int) -> dict:
    table = dict(ROW.findall(section))
    assert len(table) == expected, (
        f"the section's table parsed as {sorted(table)}; expected {expected} rows. "
        "If the table was reformatted, this parser needs to change with it."
    )
    parsed = {name: {v.strip() for v in values.split(",")} for name, values in table.items()}
    for name, values in parsed.items():
        assert values <= VALUES, f"{name} lists {sorted(values - VALUES)}, which is not a state"
    return parsed


def documented(rule_set: str = "v5") -> dict:
    """The dimension table the draft states for a rule set, as name -> states."""
    text = DRAFT.read_text()
    cut = text.index(V7_HEADING)
    if rule_set == "v7":
        return _rows(text[cut:], len(authorization.DIMENSIONS_V7))
    return _rows(text[:cut], len(authorization.DIMENSIONS))


def run_vector(directory, *, as_json):
    """Run one vector the way its own expected.json says to run it.

    `--public-key receipt.pub` is not optional: without it the tool exits 64 with
    no output, and a test that compares that output against the table passes
    while checking nothing.
    """
    expected = json.loads((directory / "expected.json").read_text())
    completed = subprocess.run(
        [sys.executable, "-m", "nti_conformance.cli", "--receipt", "receipt.json",
         "--public-key", "receipt.pub", *expected["args"], *(["--json"] if as_json else [])],
        cwd=directory,
        capture_output=True,
        text=True,
    )
    return completed.stdout, completed.returncode


def states(report):
    return {name: report.claims[name].state for name in authorization.DIMENSIONS}


def states_v7(report):
    return {name: report.claims[name].state for name in authorization.DIMENSIONS_V7}


# --- the table is complete -------------------------------------------------


def test_the_draft_documents_every_dimension():
    assert set(documented()) == set(authorization.DIMENSIONS)
    assert set(documented("v7")) == set(authorization.DIMENSIONS_V7), (
        "the /7 table and the /7 rule set have drifted apart"
    )


@pytest.mark.parametrize("directory", sorted(p for p in VECTORS.iterdir() if p.is_dir()))
def test_nothing_reported_is_missing_from_the_table(directory):
    stdout, code = run_vector(directory, as_json=True)
    assert code != cli.EXIT_USAGE, f"{directory.name}: the verifier refused the command line"
    payload = json.loads(stdout.strip().splitlines()[-1])
    rule_set = payload["claims"]["rule_set"]
    table = documented("v7") if len(rule_set) == len(authorization.DIMENSIONS_V7) else documented()
    claims = payload["claims"]["dimensions"]
    assert set(claims) == set(rule_set), (
        f"{directory.name} reported {sorted(claims)} for a rule set of {sorted(rule_set)}"
    )
    for dimension, claim in claims.items():
        assert claim["state"] in table[dimension], (
            f"{directory.name} reported {dimension}={claim['state']}, which the draft does not list"
        )


def test_the_text_report_uses_the_same_words_as_the_table():
    """The human output explains the dimensions that are not established.

    It is a different renderer from `--json`, so it gets its own check: a word
    invented in one and not the other is a reader's problem, not a parser's.
    """
    directory = VECTORS / "02-allow-with-revoked-authority"
    stdout, code = run_vector(directory, as_json=False)
    assert code == cli.EXIT_REJECTED, stdout
    printed = EMITTED.findall(stdout)
    assert len(printed) >= 3, f"expected several explained dimensions, saw {printed}"
    table = documented()
    for value, dimension in printed:
        assert dimension in table, f"the report printed unknown dimension {dimension!r}"
        assert value in table[dimension], (
            f"the report printed {dimension}={value}, which the draft does not list"
        )


# --- every listed value is reachable ---------------------------------------


def authority(approved="sha256:" + "11" * 32, **overrides):
    document = {
        "schema": "nti.authorization/1",
        "authorizer_id": "org:authority",
        "authorizer_key_id": "sha256:" + "aa" * 32,
        "approved_effect_digest": approved,
        "scope": "reports:read",
        "authorized_at": "2027-05-01T09:00:00Z",
        "expires_at": "2027-05-01T11:00:00Z",
        "signature": {"alg": "ML-DSA-87", "value": "00"},
    }
    document.update(overrides)
    named = sha256_hex(canonical_bytes(
        {k: v for k, v in document.items() if k not in ("signature", "authorization_id")}
    ))
    document["authorization_id"] = "sha256:" + named
    return document


def authority_state(revoked_at: str | None = None):
    """A statement about the grant that this receiver has already checked."""
    return authorization.AuthorityState(
        document={},
        authorized_at=None,
        expires_at=None,
        revoked_at=authorization.parse_instant(revoked_at),
        issued_at=None,
        authorizer_id="org:authority",
        verified=True,
        why="",
    )


REVOKED_STATUS = {
    "reason_code": "revoked",
    "revoked_at": "2027-05-01T09:59:00Z",
    "response_digest": "sha256:" + "22" * 32,
    "recorded_at": "2027-05-01T09:59:30Z",
}


def applied(applied_at: str, *, uncertainty: int = 0):
    """This receiver's own signed record of when it applied the withdrawal."""
    public, secret = ML_DSA_87.keygen()
    document = revocation_applied.build(
        "org:receiver",
        applied_at,
        status_source="registry:test",
        status_record=REVOKED_STATUS,
        revoked_at=REVOKED_STATUS["revoked_at"],
        reason_code="revoked",
        clock_source="verifier-clock",
        uncertainty_seconds=uncertainty,
    )
    signed = revocation_applied.sign(document, secret, public)
    return revocation_applied.load(
        [signed],
        lambda *_: True,
        public_key=public,
        expected_verifier_id="org:receiver",
        status_record=REVOKED_STATUS,
    )


APPROVED = "sha256:" + "11" * 32
OTHER = "sha256:" + "22" * 32

BASE = {
    "schema": "nti.receipt.pq/5",
    "issued_at": "2027-05-01T10:00:00Z",
    "decision": "Allow",
    "action": {"payload_hash": APPROVED},
    "authority": authority(),
    "observed_status": {
        "reason_code": "executed",
        "response_digest": OTHER,
        "revoked_at": None,
        "recorded_at": "2027-05-01T09:59:30Z",
    },
    "signing_key_id": "sha256:" + "bb" * 32,
}

# (receipt, evaluate() options) pairs. Each one is a state the draft lists, and
# the assertions below fail if a listed state has no case that reaches it.
CASES = [
    ("everything established", BASE, dict(
        integrity="PASS", authority_verdict="PASS", signature_verdict="PASS",
        authorizer_key=b"k", verifier=lambda *_: True, signer_key_id=BASE["signing_key_id"])),
    ("bytes do not hold", {**BASE, "merkle_root": "00"}, dict(
        integrity="FAIL", authority_verdict="PASS", signature_verdict="FAIL",
        authorizer_key=b"k", verifier=lambda *_: True, signer_key_id=BASE["signing_key_id"])),
    ("integrity undecided", BASE, dict(
        integrity="INCONCLUSIVE", authority_verdict="PASS", signature_verdict=None,
        authorizer_key=b"k", verifier=lambda *_: True, signer_key_id=BASE["signing_key_id"])),
    ("signature never examined", BASE, dict(
        integrity="PASS", authority_verdict="PASS", signature_verdict=None,
        authorizer_key=b"k", verifier=lambda *_: True, signer_key_id=BASE["signing_key_id"])),
    ("another signing key", BASE, dict(
        integrity="PASS", authority_verdict="PASS", signature_verdict="PASS",
        authorizer_key=b"k", verifier=lambda *_: True, signer_key_id="sha256:" + "cc" * 32)),
    ("no expected signer", BASE, dict(
        integrity="PASS", authority_verdict="PASS", signature_verdict="PASS",
        authorizer_key=b"k", verifier=lambda *_: True)),
    ("authority signature does not verify", BASE, dict(
        integrity="PASS", authority_verdict="PASS", signature_verdict="PASS",
        authorizer_key=b"k", verifier=lambda *_: False, signer_key_id=BASE["signing_key_id"])),
    ("no authorizer key supplied", BASE, dict(
        integrity="PASS", authority_verdict="PASS", signature_verdict="PASS",
        verifier=lambda *_: True, signer_key_id=BASE["signing_key_id"])),
    ("authority expired before the instant", {**BASE, "authority": authority(
        expires_at="2027-05-01T09:30:00Z")}, dict(
        integrity="PASS", authority_verdict="PASS", signature_verdict="PASS",
        authorizer_key=b"k", verifier=lambda *_: True, signer_key_id=BASE["signing_key_id"])),
    ("decision contradicts its own status", {**BASE, "observed_status": {
        "reason_code": "revoked", "revoked_at": "2027-05-01T09:59:00Z",
        "response_digest": OTHER, "recorded_at": "2027-05-01T09:59:30Z"}}, dict(
        integrity="PASS", authority_verdict="PASS", signature_verdict="PASS",
        authorizer_key=b"k", verifier=lambda *_: True, signer_key_id=BASE["signing_key_id"])),
    ("revoked before the instant", {**BASE, "observed_status": {
        "reason_code": "revoked", "revoked_at": "2027-05-01T09:59:00Z",
        "response_digest": OTHER, "recorded_at": "2027-05-01T09:59:30Z"}}, dict(
        integrity="PASS", authority_verdict="PASS", signature_verdict="PASS",
        authorizer_key=b"k", verifier=lambda *_: True, signer_key_id=BASE["signing_key_id"])),
    ("the receiver had applied the withdrawal the snapshot records", BASE, dict(
        integrity="PASS", authority_verdict="PASS", signature_verdict="PASS",
        authorizer_key=b"k", verifier=lambda *_: True, signer_key_id=BASE["signing_key_id"],
        authority_state=authority_state(revoked_at="2027-05-01T09:30:00Z"),
        revocation_application=applied("2027-05-01T09:00:00Z"))),
    ("the receiver applied that withdrawal after the instant", BASE, dict(
        integrity="PASS", authority_verdict="PASS", signature_verdict="PASS",
        authorizer_key=b"k", verifier=lambda *_: True, signer_key_id=BASE["signing_key_id"],
        authority_state=authority_state(revoked_at="2027-05-01T09:30:00Z"),
        revocation_application=applied("2027-05-01T11:00:00Z"))),
    ("the receiver's clock uncertainty spans the instant", BASE, dict(
        integrity="PASS", authority_verdict="PASS", signature_verdict="PASS",
        authorizer_key=b"k", verifier=lambda *_: True, signer_key_id=BASE["signing_key_id"],
        authority_state=authority_state(revoked_at="2027-05-01T09:30:00Z"),
        revocation_application=applied("2027-05-01T09:59:20Z", uncertainty=30))),
    ("a signed snapshot says the authority was gone", BASE, dict(
        integrity="PASS", authority_verdict="PASS", signature_verdict="PASS",
        authorizer_key=b"k", verifier=lambda *_: True, signer_key_id=BASE["signing_key_id"],
        authority_state=authority_state(revoked_at="2027-05-01T09:30:00Z"))),
    ("the authority approved another effect", {**BASE, "action": {"payload_hash": OTHER}}, dict(
        integrity="PASS", authority_verdict="PASS", signature_verdict="PASS",
        authorizer_key=b"k", verifier=lambda *_: True, signer_key_id=BASE["signing_key_id"])),
    ("revision 4 without a status block", {
        "schema": "nti.receipt.pq/4", "issued_at": BASE["issued_at"], "decision": "Allow",
        "action": {"payload_hash": APPROVED}, "signing_key_id": BASE["signing_key_id"]}, dict(
        integrity="PASS", authority_verdict="PASS", signature_verdict="PASS",
        signer_key_id=BASE["signing_key_id"])),
    ("revision 3 predates the block", {
        "schema": "nti.receipt.pq/3", "issued_at": BASE["issued_at"],
        "signing_key_id": BASE["signing_key_id"]}, dict(
        integrity="PASS", authority_verdict="PASS", signature_verdict="PASS",
        signer_key_id=BASE["signing_key_id"])),
]


def test_every_value_the_draft_lists_is_reachable():
    reachable = {name: set() for name in authorization.DIMENSIONS}
    for _, receipt, options in CASES:
        for name, state in states(authorization.evaluate(receipt, **options)).items():
            reachable[name].add(state)
    table = documented()
    for name, values in table.items():
        missing = values - reachable[name]
        assert not missing, (
            f"{name}: the draft lists {sorted(missing)} and no case reaches "
            f"{'them' if len(missing) > 1 else 'it'}; reachable {sorted(reachable[name])}"
        )
        assert reachable[name] <= values, (
            f"{name}: the code emits {sorted(reachable[name] - values)}, which the draft does not list"
        )


# --- the two questions that were answered wrongly --------------------------


def test_a_revision_3_receipt_is_not_asked_the_decision_questions():
    report = authorization.evaluate(
        {"schema": "nti.receipt.pq/3", "issued_at": BASE["issued_at"],
         "signing_key_id": BASE["signing_key_id"]},
        integrity="PASS", authority_verdict="PASS", signature_verdict="PASS",
        signer_key_id=BASE["signing_key_id"],
    )
    assert report.claims["receipt_integrity"].state == "established"
    assert report.claims["signature_validity"].state == "established"
    assert report.claims["signer_identity"].state == "established"
    for dimension in authorization.DECISION_DIMENSIONS:
        assert report.claims[dimension].state == "not_applicable", dimension


def test_a_revision_4_receipt_that_omits_the_block_is_not_answered():
    """The schema asks; the receipt does not answer. That is not "not applicable"."""
    report = authorization.evaluate(
        {"schema": "nti.receipt.pq/4", "issued_at": BASE["issued_at"], "decision": "Allow",
         "action": {"payload_hash": APPROVED}, "signing_key_id": BASE["signing_key_id"]},
        integrity="PASS", authority_verdict="PASS", signature_verdict="PASS",
        signer_key_id=BASE["signing_key_id"],
    )
    for dimension in authorization.DECISION_DIMENSIONS:
        assert report.claims[dimension].state == "not_established", dimension
        assert "no" in report.claims[dimension].basis or "carries" in report.claims[dimension].basis


def test_the_two_refusals_are_told_apart():
    """A schema that never asks and a receipt that does not answer read differently."""
    never_asked = authorization.evaluate(
        {"schema": "nti.receipt.pq/2", "issued_at": BASE["issued_at"]},
        integrity="PASS", authority_verdict="PASS", signature_verdict="PASS",
    )
    unanswered = authorization.evaluate(
        {"schema": "nti.receipt.pq/4", "issued_at": BASE["issued_at"]},
        integrity="PASS", authority_verdict="PASS", signature_verdict="PASS",
    )
    for dimension in authorization.DECISION_DIMENSIONS:
        assert never_asked.claims[dimension].state == "not_applicable"
        assert unanswered.claims[dimension].state == "not_established"
        assert never_asked.claims[dimension].basis != unanswered.claims[dimension].basis


# --- the revision 3 path, end to end ---------------------------------------


def revision_3_receipt(tmp_path):
    """A signed `nti.receipt.pq/3` receipt, minted here so the path has a case."""
    public, secret = ML_DSA_87.keygen()
    body = {
        "schema": "nti.receipt.pq/3",
        "receipt_id": "3a1c0f18-0003-4000-8000-000000000003",
        "issued_at": "2027-05-01T10:00:00Z",
        "action": {"actor": "agent:reader@org:test", "payload_hash": APPROVED},
        "decision": {"outcome": "Allow"},
        "merkle_domain": {"leaf_prefix": LEAF_PREFIX, "node_prefix": NODE_PREFIX},
        "signing_key_id": "sha256:" + sha256_hex(public),
    }
    body["leaves"] = [
        sha256_hex(canonical_bytes(body["action"])),
        sha256_hex(canonical_bytes(body["decision"])),
    ]
    body["merkle_root"] = merkle_root(body["leaves"])
    body["signature"] = {"alg": "ML-DSA-87", "value": ML_DSA_87.sign(secret, canonical_bytes(body)).hex()}
    receipt = tmp_path / "receipt.json"
    receipt.write_text(json.dumps(body), encoding="utf-8")
    key = tmp_path / "receipt.pub"
    key.write_text(public.hex() + "\n", encoding="utf-8")
    return receipt, key, body


def test_a_revision_3_receipt_verifies_and_says_what_was_not_asked(tmp_path, capsys):
    receipt, key, body = revision_3_receipt(tmp_path)
    code = cli.main(["--receipt", str(receipt), "--public-key", str(key),
                     "--signer-key-id", body["signing_key_id"], "--json"])
    out = capsys.readouterr().out
    assert code == cli.EXIT_VERIFIED, out
    claims = json.loads(out.strip().splitlines()[-1])["claims"]["dimensions"]
    assert claims["receipt_integrity"]["state"] == "established"
    assert claims["signature_validity"]["state"] == "established"
    assert claims["signer_identity"]["state"] == "established"
    for dimension in authorization.DECISION_DIMENSIONS:
        assert claims[dimension]["state"] == "not_applicable", (
            f"{dimension}: {claims[dimension]['state']} ({claims[dimension]['basis']})"
        )
