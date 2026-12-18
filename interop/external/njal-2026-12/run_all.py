#!/usr/bin/env python3
"""Run every NTI vector in this bundle against one verifier build.

Usage:
    ./run_all.py /path/to/nti-conformance

Writes results.json beside this script and exits 1 if any verdict differs from
the expected table. The expected table is read from each directory's cases.json,
not restated here, so a change in behaviour has to be argued with the table.
"""

from __future__ import annotations

import json
import pathlib
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
V = HERE / "vectors"


def run(verifier: str, args: list[str]) -> tuple[int, dict | None]:
    proc = subprocess.run([verifier, *args, "--json"], capture_output=True, text=True)
    try:
        return proc.returncode, json.loads(proc.stdout)
    except json.JSONDecodeError:
        return proc.returncode, None


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__)
        return 64
    verifier = sys.argv[1]
    rows: list[dict] = []

    def record(case: str, expected: str, exit_expected: int, code: int, out: dict | None) -> None:
        got = (out or {}).get("final_verdict", "ERROR")
        rows.append({
            "case": case,
            "expected": expected,
            "expected_exit": exit_expected,
            "got": got,
            "exit": code,
            "ok": got == expected and code == exit_expected,
            "layers": {k: (out or {}).get(k) for k in
                       ("integrity_verdict", "authority_verdict",
                        "anchor_verdict", "clearing_verdict")},
        })

    # revision 1: three pinned fixtures
    v1 = V / "wimse-v1"
    for name, expected, exit_expected in [
        ("WIMSE-EX-01-execution-observed", "PASS", 0),
        ("WIMSE-A-zero-arrivals-window-open", "INCONCLUSIVE", 2),
        ("WIMSE-B-zero-arrivals-sealed-submission", "FAIL", 1),
    ]:
        code, out = run(verifier, ["--receipt", str(v1 / f"{name}.json"),
                                   "--public-key", str(v1 / "WIMSE-EX-01.pub")])
        record(f"v1/{name}", expected, exit_expected, code, out)

    # revision 2: six cases from cases.json
    v2 = V / "wimse-v2"
    for name, spec in json.loads((v2 / "cases.json").read_text()).items():
        code, out = run(verifier, ["--receipt", str(v2 / "receipts" / f"{name}.json"),
                                   "--public-key", str(v2 / "keys" / "WIMSE-V2-EX-01.pub")])
        record(f"v2/{name}", spec["final_verdict"], spec["exit"], code, out)

    # revision 3: fourteen cases, four layers
    v3 = V / "wimse-v3"
    for name, spec in json.loads((v3 / "cases.json").read_text()).items():
        if name.startswith("_"):
            continue
        args = ["--receipt", str(v3 / spec["receipt"]),
                "--public-key", str(v3 / "keys" / "WIMSE-V3-EX-01.pub"),
                "--mode", spec["mode"]]
        if spec.get("trust_store"):
            args += ["--trust-store", str(v3 / spec["trust_store"])]
        if spec.get("state"):
            args += ["--anchor-state", str(v3 / spec["state"])]
        code, out = run(verifier, args)
        record(f"v3/{name}", spec["final_verdict"], spec["exit"], code, out)

    # the six vectors in Njål Soll's thread, as NTI receipts
    for name, expected, exit_expected in [
        ("njal-f-valid", "PASS", 0),
        ("njal-a-replay-second", "PASS", 0),
        ("njal-b-stolen-bearer", "PASS", 0),
        ("njal-c1-mutated-after-signing", "FAIL", 1),
        ("njal-c2-signed-over-mutation", "PASS", 0),
        ("njal-c3-authorized-retry", "PASS", 0),
        ("njal-d-sealed-zero-arrivals", "FAIL", 1),
        ("njal-e-no-observation", "INCONCLUSIVE", 2),
    ]:
        code, out = run(verifier, ["--receipt", str(V / "receipts" / f"{name}.json"),
                                   "--public-key", str(V / "keys" / "NJAL-EX-01.pub")])
        record(f"njal/{name}", expected, exit_expected, code, out)

    (HERE / "results.json").write_text(json.dumps(rows, indent=2) + "\n")
    bad = [r for r in rows if not r["ok"]]
    for r in rows:
        mark = "ok  " if r["ok"] else "DIFF"
        print(f"{mark} {r['case']:<44} {r['got']:<13} exit={r['exit']}")
    print(f"\n{len(rows) - len(bad)}/{len(rows)} as expected")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
