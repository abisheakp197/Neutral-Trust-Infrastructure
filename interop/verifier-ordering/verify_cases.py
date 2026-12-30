"""Read every verifier-ordering case and compare the answer with the pinned one.

    .venv/bin/python interop/verifier-ordering/verify_cases.py --verifier both

`--observe` prints what the implementations answer without comparing it to
`cases.json`, which is how a new case is pinned after its expected answer has
been worked out from the rule rather than from the code.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
CASES = HERE / "cases.json"
TS_CLI = HERE.parents[1] / "packages" / "nti-verify-ts" / "dist" / "cli.js"


def run_case(name: str, case: dict, verifier: str = "python") -> dict:
    if verifier == "typescript":
        command = ["node", str(TS_CLI), str(HERE / case["receipt"]), "--key", str(HERE / case["key"]), "--json"]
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
    completed = subprocess.run(command, capture_output=True, text=True, cwd=HERE)
    if completed.returncode not in (0, 1, 2):
        return {"error": completed.stderr.strip() or f"exit {completed.returncode}"}
    report = json.loads(completed.stdout)
    claims = report.get("claims") or {}
    dimensions = claims.get("dimensions") or {}
    return {
        "name": name,
        "verdict": report.get("final_verdict") or report["verdict"],
        "exit": completed.returncode,
        "dimensions": {name: (dimensions.get(name) or {}).get("state") for name in case["dimensions"]},
        "authorized_execution": claims.get("authorized_execution"),
        "revocation_application": claims.get("revocation_application"),
        "basis": (dimensions.get("revocation_status") or {}).get("basis", ""),
    }


def disagreements(case: dict, observed: dict) -> list[str]:
    if "error" in observed:
        return [f"the verifier did not produce a report: {observed['error']}"]
    found = []
    if observed["verdict"] != case["verdict"]:
        found.append(f"verdict: expected {case['verdict']!r}, got {observed['verdict']!r}")
    if observed["exit"] != case["exit"]:
        found.append(f"exit: expected {case['exit']}, got {observed['exit']}")
    if "authorized_execution" in case and observed["authorized_execution"] != case["authorized_execution"]:
        found.append(
            f"authorized_execution: expected {case['authorized_execution']!r}, got {observed['authorized_execution']!r}"
        )
    for name, expected in case["dimensions"].items():
        if observed["dimensions"][name] != expected:
            found.append(f"{name}: expected {expected!r}, got {observed['dimensions'][name]!r}")
    return found


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    parser.add_argument("--observe", action="store_true", help="print answers without comparing them")
    parser.add_argument(
        "--verifier", choices=("python", "typescript", "both"), default="python", help="which implementation"
    )
    args = parser.parse_args(argv)

    cases = {k: v for k, v in json.loads(CASES.read_text(encoding="utf-8")).items() if not k.startswith("_")}
    verifiers = ("python", "typescript") if args.verifier == "both" else (args.verifier,)
    rows = []
    bad = 0
    for name, case in cases.items():
        answers = {verifier: run_case(name, case, verifier) for verifier in verifiers}
        if args.observe:
            rows.append({"name": name, "observed": answers})
            continue
        found = []
        for verifier, observed in answers.items():
            found.extend(f"{verifier}: {problem}" for problem in disagreements(case, observed))
        if len(verifiers) > 1 and len({o.get("verdict") for o in answers.values()}) > 1:
            found.append(
                "the two implementations disagree: "
                + ", ".join(f"{verifier}={o.get('verdict')}" for verifier, o in answers.items())
            )
        rows.append({"name": name, "ok": not found, "problems": found, "observed": answers[verifiers[0]]})
        if found:
            bad += 1
    if args.json:
        print(json.dumps(rows, indent=2))
    elif args.observe:
        for row in rows:
            for verifier, observed in row["observed"].items():
                if "error" in observed:
                    print(f"  {row['name']:34} {verifier:10} ERROR {observed['error']}")
                    continue
                print(
                    f"  {row['name']:34} {verifier:10} {observed['verdict']:13} exit {observed['exit']} "
                    f"{observed['dimensions']} ae={observed['authorized_execution']} "
                    f"app={observed['revocation_application']}"
                )
    else:
        for row in rows:
            mark = "ok  " if row["ok"] else "FAIL"
            print(
                f"  {mark} {row['name']:34} {row['observed'].get('verdict', '?'):13} exit {row['observed'].get('exit', '?')}"
            )
            for problem in row["problems"]:
                print(f"         {problem}")
        print(f"{len(rows) - bad}/{len(rows)} as expected")
    return 0 if (bad == 0 or args.observe) else 1


if __name__ == "__main__":
    raise SystemExit(main())
