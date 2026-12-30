"""Run the eight evaluation areas over the sealed cases and compare the answers.

    .venv/bin/python reports/evidence-packages/ravindra-evaluation/run_evaluation.py
    .venv/bin/python reports/evidence-packages/ravindra-evaluation/run_evaluation.py --json

Every case is a sealed directory or entry that already exists in this repository
and is covered by its own `MANIFEST.sha256`; this file adds no fixtures. It runs
the Python verifier and, where the case is in a suite both implementations cover,
the TypeScript verifier, then compares both against the expectation pinned in the
case and against each other.

Exit codes: 0 every comparison matched, 1 a comparison did not match, 64 this
file is not inside a checkout (no `interop/` beside it, so there are no cases to
run). A missing Node build is not an error: the run reports the Python side only
and records `"node": false`.
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
INTEROP = ROOT / "interop"
TS_CLI = ROOT / "packages" / "nti-verify-ts" / "dist" / "cli.js"
V3_KEY = "keys/WIMSE-V3-EX-01.pub"

AREAS: list[tuple[str, list[tuple[str, str]]]] = [
    (
        "1. Receiver-side authorization",
        [
            ("v7", "01-established"),
            ("v7", "02-capability-outside-scope"),
            ("v7", "11-policy-different-document"),
            ("v7", "12-policy-requires-delegation"),
            ("v7", "15-admission-rejects-authorizer"),
            ("v7", "19-direct-grant"),
            ("v7", "21-grant-subject-mismatch"),
            ("v7", "27-amount-at-the-boundary"),
            ("v7", "32-scope-names-no-capability"),
            ("v5", "01-authorized-execution-established"),
            ("v5", "02-allow-with-revoked-authority"),
            ("v5", "05-expected-effect-mismatch"),
        ],
    ),
    (
        "2. Delegation integrity",
        [
            ("v7", "03-delegation-widens"),
            ("v7", "04-delegation-chain-broken"),
            ("v7", "05-delegation-cycle"),
            ("v7", "06-delegation-outlives-parent"),
            ("v7", "07-delegation-unkeyed"),
            ("v7", "20-delegation-too-deep"),
            ("v7", "22-link-introduces-capability"),
            ("v7", "23-capability-spelling-narrows"),
            ("v7", "24-link-key-belongs-to-another-principal"),
            ("v7", "25-link-signature-forged"),
            ("v7", "26-link-schema-unreadable"),
            ("v7", "33-delegation-valid-at-arrival"),
            ("v7", "34-delegation-expired-before-arrival"),
            ("v7", "35-delegation-expiry-boundary"),
            ("v7", "36-delegation-expired-after-boundary"),
            ("v7", "38-parent-grant-expiry"),
        ],
    ),
    (
        "3. Replay resistance",
        [
            ("v3", "duplicate-redemption"),
            ("v3", "equivocation"),
            ("v3", "cross-silo-duplicate"),
        ],
    ),
    (
        "4. Execution evidence verification",
        [
            ("v3", "clean-local"),
            ("v3", "clean-high-assurance"),
            ("v3", "bad-inclusion"),
            ("review", "allow-clean"),
            ("review", "unsigned"),
            ("review", "wrong-signing-key"),
        ],
    ),
    (
        "5. Revocation and applied-at ordering",
        [
            ("revocation", "applied-after"),
            ("revocation", "applied-at-instant"),
            ("revocation", "applied-before"),
            ("revocation", "applied-before-required"),
            ("revocation", "conflicting"),
            ("revocation", "no-record"),
            ("revocation", "other-revocation"),
            ("revocation", "tampered"),
            ("revocation", "uncertainty-spans"),
            ("revocation", "unsigned"),
            ("revocation", "wrong-verifier"),
            ("v7", "08-revoked-before-instant"),
            ("v7", "09-revocation-statement-unbound"),
            ("v7", "10-revocation-evidence-missing"),
            ("v7", "14-revoked-before-acceptance"),
            ("v7", "29-revocation-after-issuance"),
            ("v7", "31-two-statements-latest-wins"),
        ],
    ),
    (
        "7. Status evidence provenance",
        [
            ("review", "allow-clean-with-response"),
            ("review", "allow-clean-response-required-absent"),
            ("review", "allow-clean-tampered-response"),
            ("review", "allow-clean-wrong-source"),
            ("review", "allow-response-stale"),
            ("review", "allow-response-unbound"),
            ("review", "allow-response-wrong-subject"),
            ("review", "allow-stale-status"),
            ("v3", "missing-source-version"),
        ],
    ),
]

SUITES = {
    "v7": INTEROP / "authorization-v7-vectors",
    "v5": INTEROP / "authorization-vectors",
    "v3": INTEROP / "wimse-v3",
    "review": INTEROP / "review-2026-12",
    "revocation": INTEROP / "revocation-application",
}


def load(suite: str, name: str) -> dict:
    """Return receipt, key and args for one case, all relative to the suite root."""
    root = SUITES[suite]
    directory = root / name
    if (directory / "expected.json").is_file():
        expected = json.loads((directory / "expected.json").read_text(encoding="utf-8"))
        return {
            "dir": directory,
            "receipt": "receipt.json",
            "key": "receipt.pub",
            "args": expected.get("args", []),
            "expected": expected,
        }
    cases = json.loads((root / "cases.json").read_text(encoding="utf-8"))
    case = cases[name]
    if suite == "v3":
        args: list[str] = []
        if case.get("mode"):
            args += ["--mode", case["mode"]]
        if case.get("trust_store"):
            args += ["--trust-store", case["trust_store"]]
        if case.get("state"):
            args += ["--anchor-state", case["state"]]
        return {"dir": root, "receipt": case["receipt"], "key": V3_KEY, "args": args, "expected": case}
    args = list(case.get("args") or [])
    if case.get("status_evidence"):
        args += ["--status-evidence", case["status_evidence"]]
    if case.get("status_key"):
        args += ["--status-evidence-key", case["status_key"]]
    if case.get("status_source"):
        args += ["--status-source", case["status_source"]]
    if case.get("require_status_evidence"):
        args.append("--require-status-evidence")
    return {
        "dir": root,
        "receipt": case["receipt"],
        "key": case["key"],
        "args": args,
        "expected": case,
    }


def resolve(directory: Path, args: list[str]) -> list[str]:
    """Make every file argument absolute; leave flags and plain words alone."""
    out: list[str] = []
    for item in args:
        candidate = directory / item
        if item.startswith("--") or not candidate.exists():
            out.append(item)
        else:
            out.append(str(candidate))
    return out


def run(command: list[str]) -> tuple[int, dict | None, str]:
    completed = subprocess.run(command, capture_output=True, text=True, timeout=300)
    try:
        return completed.returncode, json.loads(completed.stdout), completed.stderr.strip()
    except json.JSONDecodeError:
        return completed.returncode, None, (completed.stderr or completed.stdout).strip()[:300]


def python_run(case: dict) -> tuple[int, dict | None, str]:
    command = [
        sys.executable,
        "-m",
        "nti_conformance.cli",
        "--receipt",
        str(case["dir"] / case["receipt"]),
        "--public-key",
        str(case["dir"] / case["key"]),
        "--json",
    ]
    return run(command + resolve(case["dir"], case["args"]))


def typescript_run(case: dict) -> tuple[int, dict | None, str]:
    command = [
        "node",
        str(TS_CLI),
        str(case["dir"] / case["receipt"]),
        "--key",
        str(case["dir"] / case["key"]),
        "--json",
    ]
    return run(command + resolve(case["dir"], case["args"]))


def layers(output: dict) -> dict:
    """One shape for both implementations, so the comparison is about answers."""
    claims = output.get("claims") or {}
    dimensions = {
        name: value.get("state") for name, value in (claims.get("dimensions") or {}).items() if isinstance(value, dict)
    }
    return {
        "exit": output.get("exit_code", output.get("exit")),
        "verdict": output.get("final_verdict") or output.get("verdict"),
        "integrity": output.get("integrity_verdict", output.get("integrity")),
        "authority": output.get("authority_verdict", output.get("authority")),
        "anchor": output.get("anchor_verdict", output.get("anchor")),
        "clearing": output.get("clearing_verdict", output.get("clearing")),
        "authorized_execution": claims.get("authorized_execution"),
        "authorization_status": output.get("authorization_status"),
        "reasons": output.get("reasons"),
        "dimensions": dimensions,
    }


def compare(expected: dict, got: dict, code: int) -> list[str]:
    """Every pinned field that disagrees, named. An absent pin is not a check."""
    problems: list[str] = []
    if "exit" in expected and expected["exit"] != code:
        problems.append(f"exit {code} != {expected['exit']}")
    for key, field in (
        ("verdict", "verdict"),
        ("final_verdict", "verdict"),
        ("integrity_verdict", "integrity"),
        ("authority_verdict", "authority"),
        ("anchor_verdict", "anchor"),
        ("clearing_verdict", "clearing"),
        ("authorized_execution", "authorized_execution"),
        ("authorization_status", "authorization_status"),
        ("reasons", "reasons"),
    ):
        if key in expected and expected[key] != got[field]:
            problems.append(f"{key} {got[field]!r} != {expected[key]!r}")
    for name, state in (expected.get("dimensions") or {}).items():
        if got["dimensions"].get(name) != state:
            problems.append(f"{name} {got['dimensions'].get(name)!r} != {state!r}")
    return problems


def parity(py: dict, ts: dict) -> list[str]:
    problems: list[str] = []
    for field in ("exit", "verdict", "integrity", "authority", "anchor", "clearing", "authorized_execution"):
        if py[field] is not None and ts[field] is not None and py[field] != ts[field]:
            problems.append(f"{field} python {py[field]!r} vs typescript {ts[field]!r}")
    for name, state in py["dimensions"].items():
        other = ts["dimensions"].get(name)
        if other is not None and other != state:
            problems.append(f"dimension {name} python {state!r} vs typescript {other!r}")
    return problems


def receiver_area() -> dict:
    """Area 6: the reference receiver's own dispositions, not an evidence verdict."""
    expected = json.loads((ROOT / "tools" / "evaluator" / "expected-results.json").read_text(encoding="utf-8"))
    completed = subprocess.run(
        [
            sys.executable,
            str(INTEROP / "uibc-eight" / "receiver.py"),
            "--trust-store",
            str(INTEROP / "uibc-eight" / "trust-store.json"),
            "--decided-at",
            expected["decided_at"],
            "--json",
        ],
        capture_output=True,
        text=True,
        timeout=300,
    )
    rows = {row["case"]: row for row in json.loads(completed.stdout)["rows"]}
    problems: list[str] = []
    for want in expected["rows"]:
        got = rows.get(want["case"])
        if got is None:
            problems.append(f"{want['case']}: no row")
            continue
        trust = got.get("trust") or {}
        evidence = got.get("evidence") or {}
        for field, wanted, actual in (
            ("evidence", want["evidence"], evidence.get("final_verdict")),
            ("reasons", want["reasons"], evidence.get("reasons")),
            ("disposition", want["disposition"], got.get("disposition")),
            ("decision_status", want["decision_status"], got.get("decision_status")),
            ("trust.accepted", want["trust"]["accepted"], trust.get("accepted")),
            ("trust.issuer_authorized", want["trust"]["issuer_authorized"], trust.get("issuer_authorized")),
        ):
            if wanted != actual:
                problems.append(f"{want['case']}: {field} {actual!r} != {wanted!r}")
    return {"area": "6. Receiver governance and HOLD", "rows": len(expected["rows"]), "problems": problems}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="print the totals only, leaving the table to results/all.json")
    args = parser.parse_args()

    if not INTEROP.is_dir():
        print(f"run from a checkout of the repository: {ROOT} has no interop/", file=sys.stderr)
        return 64
    have_node = bool(shutil.which("node")) and TS_CLI.is_file()

    records = []
    failures = 0
    for area, cases in AREAS:
        for suite, name in cases:
            case = load(suite, name)
            py_code, py_out, py_err = python_run(case)
            record = {"area": area, "suite": suite, "case": name, "expected": case["expected"]}
            if py_out is None:
                record["python"] = {"error": py_err or f"exit {py_code} with no JSON"}
                failures += 1
            else:
                got = layers(py_out)
                problems = compare(case["expected"], got, py_code)
                record["python"] = {"layers": got, "problems": problems}
                failures += bool(problems)
            if have_node:
                ts_code, ts_out, ts_err = typescript_run(case)
                if ts_out is None:
                    record["typescript"] = {"error": ts_err or f"exit {ts_code} with no JSON"}
                    failures += 1
                else:
                    ts_got = layers(ts_out)
                    problems = compare(case["expected"], ts_got, ts_code)
                    if py_out is not None:
                        problems += parity(layers(py_out), ts_got)
                    record["typescript"] = {"layers": ts_got, "problems": problems}
                    failures += bool(problems)
            records.append(record)

    receiver = receiver_area()
    failures += len(receiver["problems"])
    records.append({"area": receiver["area"], "suite": "receiver", "case": "reference-matrix", "receiver": receiver})

    summary = {"repository": str(ROOT), "node": have_node, "records": records, "failures": failures}
    out = HERE / "results" / "all.json"
    out.parent.mkdir(exist_ok=True)
    out.write_text(json.dumps(summary, indent=1, sort_keys=True) + "\n", encoding="utf-8")

    if args.json:
        print(json.dumps({"records": len(records), "failures": failures}, indent=1))
    else:
        for record in records:
            if "receiver" in record:
                state = "ok" if not record["receiver"]["problems"] else "MISMATCH"
                print(f"{state:9} {record['area']:38} {record['receiver']['rows']} rows")
                for problem in record["receiver"]["problems"]:
                    print(f"          {problem}")
                continue
            python = record["python"]
            typescript = record.get("typescript")
            state = "ok"
            if python.get("problems") or (typescript or {}).get("problems") or python.get("error") or (typescript or {}).get("error"):
                state = "MISMATCH"
            verdict = (python.get("layers") or {}).get("verdict", python.get("error", "?"))
            twin = "" if typescript is None else f" typescript={(typescript.get('layers') or {}).get('verdict', typescript.get('error'))}"
            print(f"{state:9} {record['area']:38} {record['suite']}/{record['case']:38} python={verdict}{twin}")
            for problem in python.get("problems", []):
                print(f"          python: {problem}")
            for problem in (typescript or {}).get("problems", []):
                print(f"          typescript: {problem}")
        print(f"\n{len(records)} records, {failures} mismatches, results in {out.relative_to(ROOT)}")
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
