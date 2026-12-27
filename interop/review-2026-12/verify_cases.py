"""Read every case in `cases.json` with the verifier and compare the answer.

    python interop/review-2026-12/verify_cases.py
    python interop/review-2026-12/verify_cases.py --json

Three things are compared per case: the layer verdicts, the overall verdict with
its reason codes, and the exit code. A case that agrees on the word but not on
the reason is a difference, because a `NOT_EVALUABLE` and a `STALE`
`INCONCLUSIVE` call for different repairs.

This runs without pytest, so a reader who has cloned the repository and
installed the package can check the published vectors directly. Underscore keys
in `cases.json` carry the file's own notes and are skipped.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
CASES = HERE / "cases.json"


def run_case(name: str, case: dict) -> dict:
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
    if case.get("status_evidence"):
        command += [
            "--status-evidence",
            str(HERE / case["status_evidence"]),
            "--status-evidence-key",
            str(HERE / case["status_key"]),
        ]
    if case.get("status_source"):
        command += ["--status-source", case["status_source"]]
    if case.get("require_status_evidence"):
        command.append("--require-status-evidence")
    completed = subprocess.run(command, capture_output=True, text=True)
    if completed.returncode not in (0, 1, 2):
        return {"name": name, "error": completed.stderr.strip() or f"exit {completed.returncode}"}
    report = json.loads(completed.stdout)
    return {
        "name": name,
        "integrity_verdict": report["integrity_verdict"],
        "authority_verdict": report["authority_verdict"],
        "final_verdict": report["final_verdict"],
        "reasons": report.get("reasons") or [],
        "exit": completed.returncode,
    }


def disagreements(name: str, case: dict, observed: dict) -> list[str]:
    if "error" in observed:
        return [f"the verifier did not produce a report: {observed['error']}"]
    found = []
    for field in ("integrity_verdict", "authority_verdict", "final_verdict", "exit"):
        if observed[field] != case[field]:
            found.append(f"{field}: expected {case[field]!r}, got {observed[field]!r}")
    if sorted(observed["reasons"]) != sorted(case["reasons"]):
        found.append(f"reasons: expected {case['reasons']}, got {observed['reasons']}")
    return found


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    args = parser.parse_args(argv)

    cases = {k: v for k, v in json.loads(CASES.read_text(encoding="utf-8")).items() if not k.startswith("_")}
    rows = []
    bad = 0
    for name, case in cases.items():
        observed = run_case(name, case)
        found = disagreements(name, case, observed)
        bad += bool(found)
        rows.append({"case": name, "observed": observed, "expected": case, "differences": found})

    if args.json:
        print(json.dumps({"cases": rows, "disagreements": bad}, indent=1, sort_keys=True))
    else:
        width = max(len(row["case"]) for row in rows)
        for row in rows:
            observed = row["observed"]
            word = observed.get("final_verdict", "no report")
            reasons = ",".join(observed.get("reasons") or []) or "-"
            flag = "ok  " if not row["differences"] else "DIFF"
            print(
                f"  {flag} {row['case']:{width}}  {word:12} {reasons:14} exit {observed.get('exit', '?')}"
            )
            for difference in row["differences"]:
                print(f"       {difference}")
        print(f"{len(rows) - bad}/{len(rows)} as expected")
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
