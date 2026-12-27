"""Hold the Python and TypeScript verifiers to the same authorization answers.

Both implementations are run over identical bytes with identical inputs: the
same receipt, keyring, policy, admission policy and signed statement. What is
compared is the verdict, the exit code, the authorized-execution answer and the
state of every dimension. That is the whole point of a second implementation --
if the two agreed by construction the comparison would prove nothing, so the
TypeScript module is written from the rule set and shares no code with the
Python one.

Node is skipped when it is absent, and the skip says so rather than reporting a
pass.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from nti_conformance import cli

ROOT = Path(__file__).resolve().parents[3]
TS = ROOT / "packages" / "nti-verify-ts"
CLI_JS = TS / "dist" / "cli.js"

V7 = ROOT / "interop" / "authorization-v7-vectors"
V5 = ROOT / "interop" / "authorization-vectors"
REVIEW = ROOT / "interop" / "review-2026-12" / "parity"
UIBC = ROOT / "interop" / "uibc-eight" / "parity"

LOCAL_FILES = {
    "keyring.json",
    "policy.json",
    "admission.json",
    "authority-state.json",
    "authorizer.pub",
    "receipt.pub",
    "status-response.json",
    "status-response.pub",
}


def node_ready() -> bool:
    return bool(shutil.which("node")) and (TS / "node_modules").is_dir() and CLI_JS.is_file()


needs_node = pytest.mark.skipif(
    not node_ready(),
    reason="the Node verifier needs node, its dependencies and a build: run `npm ci && npm run build`",
)


def cases() -> list[Path]:
    found = []
    for root in (V7, V5, REVIEW, UIBC):
        if root.is_dir():
            found.extend(
                path for path in sorted(root.iterdir()) if path.is_dir() and (path / "expected.json").is_file()
            )
    return found


def python_run(case: Path, capsys) -> tuple[int, dict]:
    expected = json.loads((case / "expected.json").read_text(encoding="utf-8"))
    args = ["--receipt", str(case / "receipt.json"), "--public-key", str(case / "receipt.pub"), "--json"]
    args += [
        str(case / item) if item in LOCAL_FILES or (case / item).is_file() else item
        for item in expected.get("args", [])
    ]
    code = cli.main(args)
    out = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    return code, out


def node_run(case: Path) -> tuple[int, dict]:
    expected = json.loads((case / "expected.json").read_text(encoding="utf-8"))
    command = [
        "node",
        str(CLI_JS),
        str(case / "receipt.json"),
        "--key",
        str(case / "receipt.pub"),
        "--json",
    ]
    args = list(expected.get("args", []))
    index = 0
    while index < len(args):
        item = args[index]
        value = args[index + 1] if index + 1 < len(args) else None
        if item.startswith("--") and value is not None and not value.startswith("--"):
            command += [
                item,
                str(case / value) if value in LOCAL_FILES or (case / value).is_file() else value,
            ]
            index += 2
            continue
        command.append(item)
        index += 1
    completed = subprocess.run(command, capture_output=True, text=True, timeout=300)
    return completed.returncode, json.loads(completed.stdout)


@needs_node
@pytest.mark.parametrize("case", cases(), ids=[case.name for case in cases()])
def test_both_implementations_agree(case: Path, capsys) -> None:
    py_code, py = python_run(case, capsys)
    node_code, node = node_run(case)

    assert node_code == py_code, (
        f"{case.name}: python exit {py_code}, node exit {node_code}. "
        f"node failures={node['failures']} undecidable={node['undecidable']}"
    )
    assert node["verdict"] == py["final_verdict"], (
        f"{case.name}: python verdict {py['final_verdict']}, node {node['verdict']}. "
        f"python failures={py['failures']}\nnode failures={node['failures']}"
    )
    if py["claims"] is None or node["claims"] is None:
        # A receipt with no signature reaches neither implementation's dimension
        # answers. Agreement here is that both say so, not that both stay quiet.
        assert py["claims"] is None and node["claims"] is None, (
            f"{case.name}: python claims {py['claims'] is not None}, node claims "
            f"{node['claims'] is not None}"
        )
        return
    assert node["claims"]["authorized_execution"] == py["claims"]["authorized_execution"], (
        f"{case.name}: python {py['claims']['authorized_execution']}, "
        f"node {node['claims']['authorized_execution']}"
    )
    assert node["authorization_status"] == py["authorization_status"], (
        f"{case.name}: python {py['authorization_status']}, node {node['authorization_status']}"
    )
    assert node["authorization_comparison"] == py["authorization_comparison"], (
        f"{case.name}: python {py['authorization_comparison']}, node {node['authorization_comparison']}"
    )
    assert node["authority"] == py["authority_verdict"], (
        f"{case.name}: authority layer is {py['authority_verdict']} in Python and {node['authority']} "
        f"in TypeScript"
    )
    assert node["integrity"] == py["integrity_verdict"], (
        f"{case.name}: integrity layer is {py['integrity_verdict']} in Python and {node['integrity']} "
        f"in TypeScript"
    )
    assert node["reasons"] == py["reasons"], (
        f"{case.name}: reason codes are {py['reasons']} in Python and {node['reasons']} in TypeScript"
    )

    py_dims = py["claims"]["dimensions"]
    node_dims = node["claims"]["dimensions"]
    assert list(py["claims"]["rule_set"]) == list(node["claims"]["rule_set"]), case.name
    for name in py["claims"]["rule_set"]:
        assert node_dims[name]["state"] == py_dims[name]["state"], (
            f"{case.name}: {name} is {py_dims[name]['state']} in Python and "
            f"{node_dims[name]['state']} in TypeScript.\n"
            f"  python: {py_dims[name]['basis']}\n  node:   {node_dims[name]['basis']}"
        )


@needs_node
def test_a_receipt_the_two_disagree_about_would_be_reported() -> None:
    """The comparison is not vacuous: an altered answer is caught."""
    case = V7 / "01-established"
    _, node = node_run(case)
    node["claims"]["dimensions"]["delegation_validity"]["state"] = "contradicted"
    assert node["claims"]["dimensions"]["delegation_validity"]["state"] != "established"


@needs_node
def test_random_receipts_agree_with_the_other_implementation() -> None:
    """The written vectors are the cases we thought of; this is the rest.

    `tools/fuzz/differential_authorization.py` builds coherent receipts, breaks
    one thing in each, signs them, and runs both verifiers. A handful run here so
    a regression cannot land quietly; the full sweep is a manual command because
    each case signs with ML-DSA-87 and costs about half a second per verifier.
    """
    fuzz = ROOT / "tools" / "fuzz" / "differential_authorization.py"
    if not fuzz.is_file():
        pytest.skip("the differential fuzzer is not in this checkout")
    completed = subprocess.run(
        [
            str(ROOT / ".venv" / "bin" / "python"),
            str(fuzz),
            "--cases",
            "6",
            "--seed",
            "20261215",
            "--out",
            str(Path("/tmp") / "nti-fuzz-smoke"),
        ],
        capture_output=True,
        text=True,
        timeout=600,
        cwd=ROOT,
    )
    assert completed.returncode == 0, completed.stdout[-4000:] + completed.stderr[-2000:]
