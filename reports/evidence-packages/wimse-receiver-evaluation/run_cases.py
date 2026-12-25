#!/usr/bin/env python3
"""Run the WIMSE / authorization receiver cases and compare actual with expected.

This script does not contain a verifier. It invokes the pinned Python and TypeScript
implementations on the evidence in this package. A case whose actual verdict differs
from its expected verdict is reported as MISMATCH. A mismatch is a finding, not
something to be repaired by editing the expectation.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
CASES_FILE = HERE / "cases.json"
PYTHON_CLI = [sys.executable, "-m", "nti_conformance.cli"]
TS_CLI = REPO / "packages" / "nti-verify-ts" / "src" / "cli.ts"


def load_cases() -> dict:
    return json.loads(CASES_FILE.read_text(encoding="utf-8"))


def python_command(args: list[str]) -> list[str]:
    return [*PYTHON_CLI, *args, "--json"]


def typescript_command(args: list[str]) -> list[str]:
    return [shutil.which("node") or "node", str(TS_CLI), *args, "--json"]


def run(command: list[str], cwd: Path) -> dict:
    env = os.environ.copy()
    src = REPO / "packages" / "nti-conformance" / "src"
    env["PYTHONPATH"] = str(src) + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    try:
        completed = subprocess.run(
            command, cwd=cwd, env=env, capture_output=True, text=True, timeout=180
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"command": command, "error": str(exc), "returncode": None, "report": None}
    report = None
    try:
        report = json.loads(completed.stdout)
    except json.JSONDecodeError:
        pass
    return {
        "command": command,
        "returncode": completed.returncode,
        "report": report,
        "stdout": completed.stdout,
        "stderr": completed.stderr,
    }


def observed(run_result: dict) -> tuple[str | None, int | None]:
    report = run_result.get("report")
    if not isinstance(report, dict):
        return None, None
    if "final_verdict" in report:
        return report.get("final_verdict"), report.get("exit_code")
    return report.get("verdict"), report.get("exit")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--python-only", action="store_true")
    parser.add_argument("--typescript-only", action="store_true")
    args = parser.parse_args()
    run_python = not args.typescript_only
    run_typescript = not args.python_only
    document = load_cases()
    results = {
        "schema": "nti.evaluation-results/1",
        "pinned_commit": document.get("pinned_commit"),
        "package": "wimse-receiver-evaluation",
        "python": {},
        "typescript": {},
    }
    mismatches = 0
    errors = 0

    print(f"{'case':4} {'python':14} {'typescript':14} {'expected':14} status")
    for case in document["cases"]:
        cwd = HERE / case["cwd"]
        expected = case["expected"]
        row = []
        for language, enabled, command in (
            ("python", run_python, python_command(case["python_args"])),
            ("typescript", run_typescript, typescript_command(case["ts_args"])),
        ):
            if not enabled:
                row.append(("skipped", None))
                continue
            result = run(command, cwd)
            verdict, code = observed(result)
            results[language][case["id"]] = {
                "title": case["title"],
                "cwd": str(cwd.relative_to(HERE)),
                "command": command,
                "returncode": result.get("returncode"),
                "verdict": verdict,
                "exit": code,
                "error": result.get("error"),
                "report": result.get("report"),
            }
            if result.get("error") or verdict is None:
                errors += 1
                row.append(("ERROR", None))
            else:
                row.append((verdict, code))
        expected_verdict = expected["final_verdict"]
        expected_exit = expected["exit"]
        actual_values = [value for value, _ in row if value not in ("skipped", "ERROR")]
        if "ERROR" in [value for value, _ in row] or not actual_values:
            status = "ERROR"
        elif all(
            value == expected_verdict and code == expected_exit
            for value, code in row
            if value != "skipped"
        ):
            status = "MATCH"
        else:
            status = "MISMATCH"
            mismatches += 1
        print(f"{case['id']:4} {row[0][0]:14} {row[1][0]:14} {expected_verdict:14} {status}")

    if run_python:
        (HERE / "results" / "python.json").write_text(
            json.dumps(results["python"], indent=2) + "\n", encoding="utf-8"
        )
    if run_typescript:
        (HERE / "results" / "typescript.json").write_text(
            json.dumps(results["typescript"], indent=2) + "\n", encoding="utf-8"
        )
    (HERE / "results" / "all.json").write_text(
        json.dumps(results, indent=2) + "\n", encoding="utf-8"
    )
    print(f"\nmismatches={mismatches} errors={errors}")
    return 1 if mismatches or errors else 0


if __name__ == "__main__":
    sys.exit(main())
