"""Read every case in `cases.json` and compare the answer with the pinned one.

    .venv/bin/python interop/uibc-eight/verify_cases.py
    .venv/bin/python interop/uibc-eight/verify_cases.py --json

Compared per case: the layer verdicts, the overall verdict with its reason
codes, the exit code, and for every case that pins them the `signer_identity`
dimension, the receipt's own `authorization_status` and `authority_applicable`.

This runs without pytest, so a reader who has installed the package can check
the published matrix directly.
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
    command += list(case.get("args") or [])
    completed = subprocess.run(command, capture_output=True, text=True)
    if completed.returncode not in (0, 1, 2):
        return {"name": name, "error": completed.stderr.strip() or f"exit {completed.returncode}"}
    report = json.loads(completed.stdout)
    dimensions = ((report.get("claims") or {}).get("dimensions") or {})
    return {
        "name": name,
        "integrity_verdict": report["integrity_verdict"],
        "authority_verdict": report["authority_verdict"],
        "final_verdict": report["final_verdict"],
        "reasons": report.get("reasons") or [],
        "exit": completed.returncode,
        "signer_identity": (dimensions.get("signer_identity") or {}).get("state"),
        "authorization_status": report.get("authorization_status"),
        "authority_applicable": report.get("authority_applicable"),
    }


def disagreements(case: dict, observed: dict) -> list[str]:
    if "error" in observed:
        return [f"the verifier did not produce a report: {observed['error']}"]
    found = []
    for field in ("integrity_verdict", "authority_verdict", "final_verdict", "exit"):
        if observed[field] != case[field]:
            found.append(f"{field}: expected {case[field]!r}, got {observed[field]!r}")
    if sorted(observed["reasons"]) != sorted(case["reasons"]):
        found.append(f"reasons: expected {case['reasons']}, got {observed['reasons']}")
    for field in ("signer_identity", "authorization_status", "authority_applicable"):
        if field in case and observed[field] != case[field]:
            found.append(f"{field}: expected {case[field]!r}, got {observed[field]!r}")
    return found


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    args = parser.parse_args(argv)

    cases = {
        k: v for k, v in json.loads(CASES.read_text(encoding="utf-8")).items() if not k.startswith("_")
    }
    rows = []
    bad = 0
    for name, case in cases.items():
        observed = run_case(name, case)
        found = disagreements(case, observed)
        bad += bool(found)
        rows.append({"case": name, "observed": observed, "expected": case, "differences": found})

    if args.json:
        print(json.dumps({"cases": rows, "disagreements": bad}, indent=1, sort_keys=True))
    else:
        width = max(len(row["case"]) for row in rows)
        for row in rows:
            observed = row["observed"]
            word = observed.get("final_verdict", "no report")
            identity = observed.get("signer_identity") or "-"
            flag = "ok  " if not row["differences"] else "DIFF"
            print(f"  {flag} {row['case']:{width}}  {word:12} identity {identity:16} exit {observed.get('exit', '?')}")
            for difference in row["differences"]:
                print(f"       {difference}")
        print(f"{len(rows) - bad}/{len(rows)} as expected")
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
