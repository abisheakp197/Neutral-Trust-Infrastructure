"""Run the pinned verifier-ordering cases through both verifiers.

Every case in `interop/verifier-ordering/cases.json` is asserted here: the
receiver's verdict, its exit code, the authorized-execution answer and the state
of the two dimensions the question touches. The expectation is pinned in the
fixture, so this test fails when an implementation drifts from the rule rather
than when it drifts from the other implementation.

The TypeScript verifier runs the same evidence when node, its dependencies and a
build are present. A skipped node run is reported as a skip, never as a pass.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from nti_conformance import cli

ROOT = Path(__file__).resolve().parents[3]
CASES_DIR = ROOT / "interop" / "verifier-ordering"
CLI_JS = ROOT / "packages" / "nti-verify-ts" / "dist" / "cli.js"


def node_ready() -> bool:
    return (
        bool(shutil.which("node"))
        and (ROOT / "packages" / "nti-verify-ts" / "node_modules").is_dir()
        and CLI_JS.is_file()
    )


needs_node = pytest.mark.skipif(
    not node_ready(),
    reason="the Node verifier needs node, its dependencies and a build: run `npm ci && npm run build`",
)


def pinned() -> dict[str, dict]:
    document = json.loads((CASES_DIR / "cases.json").read_text(encoding="utf-8"))
    return {name: case for name, case in document.items() if not name.startswith("_")}


CASES = pinned()
NAMES = sorted(CASES)


def observed(report: dict, case: dict) -> dict:
    claims = report.get("claims") or {}
    dimensions = claims.get("dimensions") or {}
    return {
        "verdict": report.get("final_verdict") or report["verdict"],
        "authorized_execution": claims.get("authorized_execution"),
        "dimensions": {name: dimensions[name]["state"] for name in case["dimensions"]},
    }


def check(case: dict, code: int, found: dict) -> list[str]:
    problems = []
    if found["verdict"] != case["verdict"]:
        problems.append(f"verdict is {found['verdict']!r}, pinned {case['verdict']!r}")
    if code != case["exit"]:
        problems.append(f"exit is {code}, pinned {case['exit']}")
    if found["authorized_execution"] != case["authorized_execution"]:
        problems.append(
            f"authorized_execution is {found['authorized_execution']!r}, "
            f"pinned {case['authorized_execution']!r}"
        )
    for name, expected in case["dimensions"].items():
        if found["dimensions"][name] != expected:
            problems.append(f"{name} is {found['dimensions'][name]!r}, pinned {expected!r}")
    return problems


@pytest.mark.parametrize("name", NAMES)
def test_vector(name: str, capsys, monkeypatch) -> None:
    case = CASES[name]
    monkeypatch.chdir(CASES_DIR)
    argv = ["--receipt", case["receipt"], "--public-key", case["key"], "--json", *case["args"]]
    code = cli.main(argv)
    out = capsys.readouterr().out.strip().splitlines()[-1]
    problems = check(case, code, observed(json.loads(out), case))
    assert not problems, f"{name}: " + "; ".join(problems)


@needs_node
@pytest.mark.parametrize("name", NAMES)
def test_vector_typescript(name: str) -> None:
    case = CASES[name]
    argv = [str(CLI_JS), case["receipt"], "--key", case["key"], "--json", *case["args"]]
    completed = subprocess.run(
        ["node", *argv], capture_output=True, text=True, cwd=CASES_DIR
    )
    assert completed.returncode in (0, 1, 2), completed.stderr
    problems = check(case, completed.returncode, observed(json.loads(completed.stdout), case))
    assert not problems, f"{name}: " + "; ".join(problems)
