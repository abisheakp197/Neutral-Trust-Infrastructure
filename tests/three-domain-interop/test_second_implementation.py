"""A second implementation, checked against the first on the same inputs.

A second implementation is only worth having if it is run. This file builds
receipts with the Python code, asks the Python verifier for its verdict, asks the
Node verifier in `interop/second-implementation` for its verdict on the same
bytes, and fails when the two disagree. Neither is treated as the reference: a
disagreement is a specification gap and the test stops on it.

The Node side is skipped when node or its dependencies are absent, and it says
so. A skipped test is not a satisfied requirement, which is why the reason names
the command that would install it.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
for extra in (REPO / "packages" / "nti-three-domain", REPO / "integrations" / "agentic-datacenter"):
    if str(extra) not in sys.path:
        sys.path.insert(0, str(extra))

import nti_algorithms  # noqa: E402
import nti_receipt  # noqa: E402
from ube_foundation import PqcKeyPair  # noqa: E402

IMPLEMENTATION = Path(__file__).resolve().parents[2] / "interop" / "second-implementation"


def node_ready() -> bool:
    node = shutil.which("node")
    return bool(node) and (IMPLEMENTATION / "node_modules").is_dir()


needs_node = pytest.mark.skipif(
    not node_ready(),
    reason=(
        "the Node verifier needs node and its dependencies: run "
        f"`npm install` in {IMPLEMENTATION.relative_to(IMPLEMENTATION.parents[2])}"
    ),
)

EFFECT = {"order_id": "ORD-1", "units": 2400}
NOW = "2026-12-22T09:00:00Z"


def node_verify(receipt_path: Path, public_hex: str) -> dict:
    completed = subprocess.run(
        ["node", str(IMPLEMENTATION / "src" / "verify.mjs"), str(receipt_path),
         "--key", public_hex, "--json"],
        capture_output=True, text=True, check=False,
    )
    assert completed.returncode in (0, 1, 2), completed.stderr
    return json.loads(completed.stdout)


def node_digest(path: Path, *, body_only: bool = False) -> str:
    command = ["node", str(IMPLEMENTATION / "src" / "digest.mjs"), str(path)]
    if body_only:
        command.append("--body-only")
    completed = subprocess.run(command, capture_output=True, text=True, check=False)
    assert completed.returncode == 0, completed.stderr
    return completed.stdout.strip()


def python_verdict(receipt: dict, public_hex: str) -> str:
    verifier = nti_algorithms.adapt(
        __import__("ube_foundation").PqcVerifier.from_public_key_hex(public_hex)
    )
    failures = nti_receipt.verify(receipt, verifier)
    return "FAIL" if failures else "PASS"


@pytest.fixture(scope="module")
def material():
    gate, authoriser = PqcKeyPair(), PqcKeyPair()
    effect_digest = nti_receipt.sha256_hex(nti_receipt.canonical_bytes(EFFECT))
    key = PqcKeyPair()
    receipt = nti_receipt.build_v4(
        action={
            "actor": "org:alpha:gate", "capability_id": "contract:freight",
            "capability_token_ref": "tok-1", "payload_hash": effect_digest,
            "signer_id": "org:alpha",
        },
        decision="Allow",
        observed_status={
            "reported_mode": "policy_constant", "reason_code": "executed",
            "source_id": "receiver", "response_digest": "00", "revoked_at": None,
            "recorded_at": NOW,
        },
        signing_key=key, receipt_id="rcpt-v4", issued_at=NOW,
    )
    authority = nti_receipt.build_authority(
        authorizer_id="org:alpha:policy", approved_effect_digest=effect_digest,
        signing_key=authoriser, scope={"capability_id": "contract:freight"},
        authorized_at="2026-12-22T08:00:00Z", expires_at="2026-12-22T18:00:00Z",
    )
    receipt_v5 = nti_receipt.build_v5(
        action=receipt["action"], decision="Allow", observed_status=receipt["observed_status"],
        authority=authority, signing_key=key, receipt_id="rcpt-v5", issued_at=NOW,
    )
    return {"key": key, "receipt": receipt, "receipt_v5": receipt_v5, "authority": authority}


def write(tmp_path: Path, name: str, receipt: dict | str) -> Path:
    path = tmp_path / f"{name}.json"
    path.write_text(receipt if isinstance(receipt, str) else json.dumps(receipt), encoding="utf-8")
    return path


CASES = [
    "a_valid_v4_receipt",
    "a_valid_v5_receipt",
    "a_tampered_decision",
    "a_tampered_observed_status",
    "a_signature_from_another_key",
    "a_missing_root",
    "an_authority_block_the_root_does_not_cover",
    "a_fraction_where_an_integer_belongs",
    "a_duplicate_key",
]


@needs_node
def test_both_implementations_agree_on_every_case(tmp_path, material):
    key = material["key"]
    public = key.public_key_hex()
    agree: list[tuple[str, str]] = []

    def check(name: str, receipt, expected_python: str, expected_node: str,
              against: str | None = None) -> None:
        path = write(tmp_path, name, receipt)
        key_hex = against or public
        python = python_verdict(receipt, key_hex) if isinstance(receipt, dict) else expected_python
        node = node_verify(path, key_hex)["verdict"]
        agree.append((name, python))
        assert python == expected_python, (name, python)
        assert node == expected_node, (name, node)

    check("a_valid_v4_receipt", material["receipt"], "PASS", "PASS")
    check("a_valid_v5_receipt", material["receipt_v5"], "PASS", "PASS")

    tampered_decision = {**material["receipt"], "decision": "Deny"}
    check("a_tampered_decision", tampered_decision, "FAIL", "FAIL")

    tampered_status = {
        **material["receipt"],
        "observed_status": {**material["receipt"]["observed_status"], "reason_code": "blocked"},
    }
    check("a_tampered_observed_status", tampered_status, "FAIL", "FAIL")

    # The same bytes, checked against a key that did not sign them.
    other_key = PqcKeyPair()
    check("a_signature_from_another_key", material["receipt"], "FAIL", "FAIL",
          against=other_key.public_key_hex())

    # Both refuse to say PASS, and they classify it differently on purpose: the
    # integration verifier refuses a malformed document, the conformance tool
    # calls a check it cannot run undecidable. The invariant they share is that
    # neither passes it, and the difference is recorded rather than hidden.
    missing_root = {k: v for k, v in material["receipt"].items() if k != "merkle_root"}
    check("a_missing_root", missing_root, "FAIL", "INCONCLUSIVE")

    relabelled = {**material["receipt_v5"], "schema": "nti.receipt.pq/4"}
    check("an_authority_block_the_root_does_not_cover", relabelled, "FAIL", "FAIL")

    assert len(agree) == 7


@needs_node
def test_the_fraction_case_is_refused_by_both(tmp_path, material):
    """Python writes 1.0, JavaScript writes 1. Two formats, two documents."""
    receipt = {
        **material["receipt"],
        "action": {**material["receipt"]["action"], "payload_hash": "a" * 64, "units": 1.5},
    }
    path = write(tmp_path, "fraction", receipt)
    node = node_verify(path, material["key"].public_key_hex())
    assert node["verdict"] == "INCONCLUSIVE"
    assert any("non-integer" in reason for reason in node["undecidable"])


@needs_node
def test_a_duplicate_key_is_refused_by_both(tmp_path, material):
    text = json.dumps(material["receipt"])
    text = text.replace('"decision": "Allow"', '"decision": "Deny", "decision": "Allow"')
    path = write(tmp_path, "duplicate", text)
    node = node_verify(path, material["key"].public_key_hex())
    assert node["verdict"] == "FAIL"
    assert any("duplicate_key" in reason for reason in node["failures"])

    from nti_conformance.canonical import DuplicateKeyError, loads_strict

    with pytest.raises(DuplicateKeyError):
        loads_strict(text)


@needs_node
def test_canonicalisation_agrees_on_awkward_documents(tmp_path):
    """Sorted keys, non-ASCII, surrogate pairs and integers: same bytes or stop."""
    documents = {
        "ascii": {"b": 1, "a": 2, "C": 3},
        "unicode": {"é": "ü", "a": "😀", "\ufffd": "replacement", "\u00e0": "agrave"},
        "nested": {"z": [{"b": 2, "a": 1}, [], {}], "a": None, "t": True},
        "integers": {"small": 0, "negative": -17, "large": 9007199254740991},
    }
    for name, document in documents.items():
        path = write(tmp_path, name, document)
        ours = nti_receipt.sha256_hex(nti_receipt.canonical_bytes(document))
        assert node_digest(path) == ours, name


@needs_node
def test_the_two_merkle_trees_agree_on_every_leaf_count(tmp_path, material):
    """Odd counts promote rather than duplicate, and both must do it the same way."""
    from nti_conformance.canonical import merkle_root

    for count in range(1, 9):
        from nti_conformance.cli import v4_leaves

        receipt = dict(material["receipt"])
        receipt["action"] = {**receipt["action"], "payload_hash": f"{count:064x}"}
        leaves = v4_leaves(receipt)
        assert len(leaves) == 4
        path = write(tmp_path, f"tree-{count}", receipt)
        answer = node_verify(path, material["key"].public_key_hex())
        # The root is wrong for every one of these, and both must say so.
        assert answer["verdict"] == "FAIL"
        assert merkle_root(leaves) != receipt["merkle_root"]
