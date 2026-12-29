"""Replay the append-only publication vectors.

The point of these cases is the difference between a signed statement and an
append-only record. A current endpoint statement must not pass the append-only
question; a record with a later revocation must fail it; and a record without a
verifiable previous checkpoint must remain inconclusive.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from nti_conformance import cli

ROOT = Path(__file__).resolve().parents[3]
VECTORS = ROOT / "interop" / "authority-publication-vectors"
CASES = json.loads((VECTORS / "cases.json").read_text(encoding="utf-8"))
NODE_CLI = ROOT / "packages" / "nti-verify-ts" / "dist" / "cli.js"
needs_node = pytest.mark.skipif(
    not (shutil.which("node") and NODE_CLI.is_file()),
    reason="the Node verifier needs node and a build",
)


def node_run(case: dict) -> tuple[int, dict]:
    directory = VECTORS / case["directory"]
    args = [
        "node",
        str(NODE_CLI),
        str(directory / "receipt.json"),
        "--key",
        str(directory / "receipt.pub"),
        "--json",
    ]
    items = list(case["args"])
    index = 0
    while index < len(items):
        item = items[index]
        value = items[index + 1] if index + 1 < len(items) else None
        if item.startswith("--") and value is not None and not value.startswith("--"):
            args += [item, str(directory / value) if (directory / value).is_file() else value]
            index += 2
            continue
        args.append(item)
        index += 1
    completed = subprocess.run(args, capture_output=True, text=True, timeout=120)
    return completed.returncode, json.loads(completed.stdout)


def run(case: dict, capsys) -> tuple[int, dict]:
    directory = VECTORS / case["directory"]
    args = [
        "--receipt",
        str(directory / "receipt.json"),
        "--public-key",
        str(directory / "receipt.pub"),
        "--json",
    ]
    args += [
        str(directory / item) if (directory / item).is_file() else item
        for item in case["args"]
    ]
    code = cli.main(args)
    return code, json.loads(capsys.readouterr().out.strip().splitlines()[-1])


@pytest.mark.parametrize("case", CASES, ids=[case["name"] for case in CASES])
def test_publication_case(case: dict, capsys) -> None:
    code, out = run(case, capsys)
    assert out["final_verdict"] == case["expect"], (
        f"{case['name']}: expected {case['expect']}, got {out['final_verdict']}. "
        f"why: {case['why']}\n{out['failures']}\n{out['undecidable']}"
    )
    publication = out["claims"]["time"]["revocation_publication"]
    assert publication["supplied"] is True or case["name"] == "endpoint-only"
    if case["name"] == "endpoint-only":
        assert publication["supplied"] is False
        assert out["claims"]["dimensions"]["revocation_status"]["state"] == "not_established"
    elif case["name"] == "published-later-revocation":
        assert publication["verified"] is True
        assert publication["append_only"] is True
        # The log establishes the withdrawal. It does not say when this receiver
        # applied it, and the receiver's own clock is not in the evidence.
        basis = out["claims"]["dimensions"]["revocation_status"]["basis"]
        assert out["claims"]["dimensions"]["revocation_status"]["state"] == "not_established"
        assert "no revocation-application record was supplied" in basis
    else:
        assert publication["verified"] is False
        assert out["claims"]["dimensions"]["revocation_status"]["state"] == "not_established"
    assert code == (0 if case["expect"] == "PASS" else 1 if case["expect"] == "FAIL" else 2)


def test_append_only_case_is_not_a_single_endpoint_statement(capsys) -> None:
    """A current signed statement is not append-only evidence, even when fresh."""
    case = next(case for case in CASES if case["name"] == "endpoint-only")
    code, out = run(case, capsys)
    assert code == 2
    assert out["claims"]["dimensions"]["revocation_status"]["state"] == "not_established"
    assert "no append-only publication evidence" in out["claims"]["dimensions"]["revocation_status"]["basis"]


def test_unreachable_publication_is_inconclusive(capsys) -> None:
    """A network failure is an evidence gap, never proof that a grant is live."""
    directory = VECTORS / "endpoint-only"
    code = cli.main([
        "--receipt", str(directory / "receipt.json"),
        "--public-key", str(directory / "receipt.pub"),
        "--keyring", str(directory / "keyring.json"),
        "--policy-file", str(directory / "policy.json"),
        "--admission", str(directory / "admission.json"),
        "--authority-state", str(directory / "authority-state.json"),
        "--signer-key-id", "sha256:55338e648d9c57473ac2fd6ca28175d06486720e0d5f2deb9f9b8b5a881750bf",
        "--require-authorized-execution",
        "--require-append-only-revocation",
        "--authority-publication-url", "http://127.0.0.1:1/publication.json",
        "--authority-publication-timeout", "0.2",
        "--json",
    ])
    out = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert code == 2
    assert out["final_verdict"] == "INCONCLUSIVE"
    publication = out["claims"]["time"]["revocation_publication"]
    assert publication["supplied"] is False
    assert "not read" in publication["reason"]


@needs_node
@pytest.mark.parametrize("case", CASES, ids=[case["name"] for case in CASES])
def test_both_implementations_agree_on_publication(case: dict, capsys) -> None:
    py_code, py = run(case, capsys)
    node_code, node = node_run(case)
    assert node_code == py_code, case["name"]
    assert node["verdict"] == py["final_verdict"], case["name"]
    assert node["claims"]["authorized_execution"] == py["claims"]["authorized_execution"], case["name"]
    py_pub = py["claims"]["time"]["revocation_publication"]
    node_pub = node["claims"]["time"]["revocation_publication"]
    for name in ("supplied", "verified", "append_only", "tree_size", "previous_tree_size"):
        assert node_pub[name] == py_pub[name], f"{case['name']}: {name}"
    assert node["claims"]["dimensions"]["revocation_status"]["state"] == \
        py["claims"]["dimensions"]["revocation_status"]["state"], case["name"]
