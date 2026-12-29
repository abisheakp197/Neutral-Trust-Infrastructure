"""Read every ordering case and compare the answer with the pinned one.

    .venv/bin/python interop/revocation-application/verify_cases.py
"""

from __future__ import annotations

import argparse
import json
import pathlib
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
CASES = HERE / "cases.json"
TS_CLI = HERE.parents[1] / "packages/nti-verify-ts/dist/cli.js"


def run_case(name: str, case: dict, verifier: str = "python") -> dict:
    if verifier == "typescript":
        command = [
            "node",
            str(TS_CLI),
            str(HERE / case["receipt"]),
            "--key",
            str(HERE / case["key"]),
            "--json",
        ]
    else:
        command = [
            sys.executable,
            "-m",
            "nti_conformance.cli",
            "--receipt",
            str(HERE / case["receipt"]),
            "--public-key",
            str(HERE / case["key"]),
            "--json",
        ]
    command += list(case.get("args") or [])
    # Paths inside a case are relative to this directory, so the runner is the
    # working directory. The receipt and key are absolute for the same reason.
    completed = subprocess.run(command, capture_output=True, text=True, cwd=HERE)
    if completed.returncode not in (0, 1, 2):
        return {"name": name, "error": completed.stderr.strip() or f"exit {completed.returncode}"}
    report = json.loads(completed.stdout)
    dimensions = ((report.get("claims") or {}).get("dimensions") or {})
    return {
        "name": name,
        # The two CLIs name the overall answer differently: `final_verdict` in
        # the Python report, `verdict` in the TypeScript one.
        "verdict": report.get("final_verdict") or report["verdict"],
        "exit": completed.returncode,
        "dimensions": {name: (dimensions.get(name) or {}).get("state") for name in case["dimensions"]},
        "revocation_application": (report.get("claims") or {}).get("revocation_application"),
    }


def disagreements(case: dict, observed: dict) -> list[str]:
    if "error" in observed:
        return [f"the verifier did not produce a report: {observed['error']}"]
    found = []
    if observed["verdict"] != case["verdict"]:
        found.append(f"verdict: expected {case['verdict']!r}, got {observed['verdict']!r}")
    if observed["exit"] != case["exit"]:
        found.append(f"exit: expected {case['exit']}, got {observed['exit']}")
    for name, expected in case["dimensions"].items():
        if observed["dimensions"][name] != expected:
            found.append(f"{name}: expected {expected!r}, got {observed['dimensions'][name]!r}")
    return found


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    parser.add_argument(
        "--verifier",
        choices=("python", "typescript", "both"),
        default="python",
        help="which implementation to run (default: python)",
    )
    args = parser.parse_args(argv)

    cases = {k: v for k, v in json.loads(CASES.read_text(encoding="utf-8")).items() if not k.startswith("_")}
    verifiers = ("python", "typescript") if args.verifier == "both" else (args.verifier,)
    rows = []
    bad = 0
    for name, case in cases.items():
        answers = {verifier: run_case(name, case, verifier) for verifier in verifiers}
        found = []
        for verifier, observed in answers.items():
            found.extend(f"{verifier}: {problem}" for problem in disagreements(case, observed))
        if len(verifiers) > 1 and len({observed.get("verdict") for observed in answers.values()}) > 1:
            found.append(
                "the two implementations disagree: "
                + ", ".join(f"{name}={observed.get('verdict')}" for name, observed in answers.items())
            )
        rows.append({"name": name, "ok": not found, "problems": found, "observed": answers[verifiers[0]]})
        if found:
            bad += 1
    if args.json:
        print(json.dumps(rows, indent=2))
    else:
        for row in rows:
            mark = "ok  " if row["ok"] else "FAIL"
            print(f"  {mark} {row['name']:26} {row['observed'].get('verdict', '?'):13} exit {row['observed'].get('exit', '?')}")
            for problem in row["problems"]:
                print(f"         {problem}")
        print(f"{len(rows) - bad}/{len(rows)} as expected")
    return 0 if bad == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
