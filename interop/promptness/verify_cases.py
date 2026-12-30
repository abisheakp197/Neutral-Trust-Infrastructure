"""Read every promptness case and compare the answer with the pinned one.

    .venv/bin/python interop/promptness/verify_cases.py --verifier both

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
TS_CLI = HERE.parents[1] / "packages" / "nti-verify-ts" / "dist" / "promptness-cli.js"

DEFAULT_AUTHORITY = "base/authority-state.json"
DEFAULT_PROFILE = "profile-30s.json"


def command_for(case: dict, verifier: str) -> list[str]:
    if verifier == "typescript":
        command = ["node", str(TS_CLI)]
    else:
        command = [sys.executable, "-m", "nti_conformance.promptness_cli"]
    for name in case.get("receipts") or []:
        command += ["--receipt", str(HERE / name)]
    for name in case.get("applications") or []:
        command += ["--application", str(HERE / name)]
    authority = case["authority_state"] if "authority_state" in case else DEFAULT_AUTHORITY
    if authority:
        command += ["--authority-state", str(HERE / authority)]
    command += ["--profile", str(HERE / (case.get("profile") or DEFAULT_PROFILE))]
    command += ["--verifier-key", str(HERE / "keys" / "VERIFIER.pub")]
    command += ["--keyring", str(HERE / "keyring.json")]
    command += ["--membership", str(HERE / "membership.json")]
    if case.get("received_commit"):
        command += ["--received-commit", str(HERE / case["received_commit"])]
    if case.get("applied_commit"):
        command += ["--applied-commit", str(HERE / case["applied_commit"])]
    command += list(case.get("args") or [])
    return command + ["--json"]


def run_case(name: str, case: dict, verifier: str = "python") -> dict:
    completed = subprocess.run(command_for(case, verifier), capture_output=True, text=True, cwd=HERE)
    if completed.returncode not in (0, 1, 2, 3):
        return {"error": completed.stderr.strip() or f"exit {completed.returncode}"}
    try:
        report = json.loads(completed.stdout)
    except json.JSONDecodeError:
        return {"error": f"output is not JSON: {completed.stdout[:200]!r}"}
    dimensions = report.get("dimensions") or {}
    return {
        "name": name,
        "promptness": report.get("promptness"),
        "exit": completed.returncode,
        "dimensions": {key: (value or {}).get("state") for key, value in dimensions.items()},
        "contradicted": report.get("contradicted_dimensions"),
        "reasons": report.get("reasons"),
        "elapsed_seconds": report.get("elapsed_seconds"),
        "maximum_application_delay_seconds": report.get("maximum_application_delay_seconds"),
    }


def disagreements(case: dict, observed: dict) -> list[str]:
    if "error" in observed:
        return [f"the evaluator did not produce a report: {observed['error']}"]
    expected = case["expect"]
    found = []
    if observed["promptness"] != expected["promptness"]:
        found.append(f"promptness: expected {expected['promptness']!r}, got {observed['promptness']!r}")
    if observed["exit"] != expected["exit"]:
        found.append(f"exit: expected {expected['exit']}, got {observed['exit']}")
    for name, state in (expected.get("dimensions") or {}).items():
        if observed["dimensions"].get(name) != state:
            found.append(f"{name}: expected {state!r}, got {observed['dimensions'].get(name)!r}")
    if "contradicted" in expected and observed["contradicted"] != expected["contradicted"]:
        found.append(
            f"contradicted dimensions: expected {expected['contradicted']}, got {observed['contradicted']}"
        )
    for reason in expected.get("reasons") or []:
        if reason not in (observed["reasons"] or []):
            found.append(f"reason {reason!r} is missing from {observed['reasons']}")
    return found


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    parser.add_argument("--observe", action="store_true", help="print answers without comparing them")
    parser.add_argument(
        "--verifier", choices=("python", "typescript", "both"), default="python", help="which implementation"
    )
    args = parser.parse_args(argv)

    cases = json.loads(CASES.read_text(encoding="utf-8"))["cases"]
    verifiers = ("python", "typescript") if args.verifier == "both" else (args.verifier,)
    failures = 0
    results = []
    for verifier in verifiers:
        for case in cases:
            observed = run_case(case["name"], case, verifier)
            if args.observe:
                results.append({"verifier": verifier, "case": case["name"], **observed})
                continue
            found = disagreements(case, observed)
            results.append(
                {
                    "verifier": verifier,
                    "case": case["name"],
                    "ok": not found,
                    "promptness": observed.get("promptness"),
                    "disagreements": found,
                }
            )
            if found:
                failures += 1
                print(f"FAIL {verifier}: {case['name']}")
                for item in found:
                    print(f"  {item}")

    if args.json:
        print(json.dumps(results, indent=1, sort_keys=True))
    elif args.observe:
        for item in results:
            print(
                f"{item['verifier']:10s} {item['case']:38s} {str(item.get('promptness')):14s} "
                f"exit {item.get('exit')} {item.get('reasons') or ''}"
            )
    elif not failures:
        print(f"{len(cases) * len(verifiers)} cases as expected ({args.verifier})")
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
