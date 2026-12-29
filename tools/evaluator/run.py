#!/usr/bin/env python3
"""Run the NTI evaluator checks from a source checkout.

This is the runner an independent engineering team can execute without the
maintainer present. It verifies the fixture manifests, runs the sealed and
review vectors, produces receiver decision records, demonstrates two receivers
reaching different reliance decisions over the same evidence, verifies a
receiver attestation, and checks that a decision reproduces from its recorded
evaluation instant.

It does not claim independent verification. The runner records the commit and
working-tree state it actually saw; an external evaluator supplies the
independence.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
EVALUATOR = Path(__file__).resolve().parent
DECIDED_AT = "2026-12-27T00:00:00Z"
EXPECTED = EVALUATOR / "expected-results.json"


def command(argv: list[str], *, cwd: Path = ROOT, timeout: int = 1800) -> dict:
    try:
        completed = subprocess.run(
            argv,
            cwd=cwd,
            capture_output=True,
            text=True,
            timeout=timeout,
            env={**os.environ, "PYTHONPATH": str(ROOT / "packages" / "nti-neutral")},
        )
    except FileNotFoundError as exc:
        return {"argv": argv, "exit": 127, "stdout": "", "stderr": str(exc)}
    except subprocess.TimeoutExpired as exc:
        return {"argv": argv, "exit": 124, "stdout": exc.stdout or "", "stderr": "timed out"}
    return {
        "argv": argv,
        "exit": completed.returncode,
        "stdout": completed.stdout,
        "stderr": completed.stderr,
    }


def check(name: str, result: dict, detail: str = "") -> dict:
    return {
        "name": name,
        "ok": result.get("exit") == 0,
        "command": " ".join(result.get("argv") or []),
        "exit": result.get("exit"),
        "detail": detail,
        "stdout_tail": (result.get("stdout") or "")[-2000:],
        "stderr_tail": (result.get("stderr") or "")[-2000:],
    }


def git_state() -> dict:
    if not (ROOT / ".git").exists():
        return {"commit": None, "clean": None}
    head = command(["git", "rev-parse", "HEAD"])
    status = command(["git", "status", "--porcelain"])
    return {
        "commit": head["stdout"].strip() if head["exit"] == 0 else None,
        "clean": (status["stdout"].strip() == "") if status["exit"] == 0 else None,
        "status": status["stdout"].strip() if status["exit"] == 0 else None,
    }


def pin_check(state: dict) -> dict:
    path = ROOT / "tools" / "evaluator" / "PIN.json"
    pin = None
    if path.is_file():
        try:
            record = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            record = {}
        tag = record.get("tag")
        if tag:
            resolved = command(["git", "rev-parse", f"{tag}^{{commit}}"])
            pin = resolved["stdout"].strip() if resolved["exit"] == 0 else f"tag {tag} (unresolved)"
        else:
            pin = record.get("commit")
    head = state.get("commit")
    if pin in (None, "PENDING"):
        note = "no pin recorded; the commit printed above is what was read"
        ok = True
    elif pin == head:
        note = "the checked-out commit is the pinned commit"
        ok = True
    else:
        note = f"evaluating {head}, pinned {pin}: results describe the tree as it is, not the pin"
        ok = True
    return {"name": "pin:commit", "ok": ok, "exit": 0, "pin": pin, "head": head, "detail": note}


def verify_manifest(manifest: Path) -> dict:
    errors = []
    entries = 0
    for line in manifest.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            errors.append(f"unreadable manifest line: {line!r}")
            continue
        wanted, relative = parts[0], parts[1].strip()
        target = manifest.parent / relative
        entries += 1
        if not target.is_file():
            errors.append(f"{relative}: missing")
            continue
        actual = hashlib.sha256(target.read_bytes()).hexdigest()
        if actual != wanted:
            errors.append(f"{relative}: expected {wanted}, got {actual}")
    return {"entries": entries, "errors": errors}


def manifest_checks() -> list[dict]:
    checks = []
    manifests = sorted(ROOT.glob("interop/**/MANIFEST.sha256"))
    evaluator_manifest = EVALUATOR / "MANIFEST.sha256"
    if evaluator_manifest.exists():
        manifests.append(evaluator_manifest)
    if not manifests:
        return [{"name": "manifests", "ok": False, "detail": "no MANIFEST.sha256 found"}]
    for manifest in manifests:
        result = verify_manifest(manifest)
        checks.append(
            {
                "name": f"manifest:{manifest.parent.relative_to(ROOT)}",
                "ok": not result["errors"],
                "command": f"sha256 manifest {manifest.relative_to(ROOT)}",
                "exit": 0 if not result["errors"] else 1,
                "detail": f"{result['entries']} entries",
                "differences": result["errors"],
            }
        )
    return checks


def read_records(path: Path) -> dict[str, dict]:
    return {row["case"]: row for row in json.loads(path.read_text(encoding="utf-8"))["rows"]}


def run_receiver(args: list[str], out_dir: Path, name: str) -> tuple[dict | None, dict]:
    record_path = out_dir / f"{name}.json"
    result = command(
        [
            sys.executable,
            str(ROOT / "interop" / "uibc-eight" / "receiver.py"),
            *args,
            "--decided-at",
            DECIDED_AT,
            "--record",
            str(record_path),
            "--json",
        ]
    )
    rows = read_records(record_path) if record_path.exists() else None
    return rows, result


def compare_expected(rows: dict[str, dict], out_dir: Path) -> tuple[bool, list[dict], dict]:
    expected = json.loads(EXPECTED.read_text(encoding="utf-8"))
    differences = []
    seen = {}
    for wanted in expected["rows"]:
        case = wanted["case"]
        record = rows.get(case)
        if record is None:
            differences.append({"case": case, "field": "record", "expected": "present", "actual": None})
            continue
        seen[case] = record
        pairs = [
            ("evidence", wanted["evidence"], record["evidence"]["final_verdict"]),
            ("reasons", wanted["reasons"], record["evidence"]["reasons"]),
            ("disposition", wanted["disposition"], record["disposition"]),
            ("decision_status", wanted["decision_status"], record["decision_status"]),
            ("trust.accepted", wanted["trust"]["accepted"], (record.get("trust") or {}).get("accepted")),
            (
                "trust.issuer_authorized",
                wanted["trust"]["issuer_authorized"],
                (record.get("trust") or {}).get("issuer_authorized"),
            ),
        ]
        for field, expected_value, actual in pairs:
            if expected_value != actual:
                differences.append(
                    {"case": case, "field": field, "expected": expected_value, "actual": actual}
                )
    missing = sorted(set(rows) - set(seen))
    for case in missing:
        differences.append({"case": case, "field": "unexpected", "expected": None, "actual": case})
    (out_dir / "observed-decisions.json").write_text(
        json.dumps({"rows": list(rows.values())}, indent=1, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return not differences, differences, expected


def policy_demo(out_dir: Path) -> tuple[bool, dict]:
    example = json.loads(
        (ROOT / "interop" / "uibc-eight" / "receiver-policy.example.json").read_text(
            encoding="utf-8"
        )
    )
    store = json.loads(
        (ROOT / "interop" / "uibc-eight" / "trust-store.json").read_text(encoding="utf-8")
    )
    accept = json.loads(json.dumps(example))
    accept["trust_store"] = store

    strict = json.loads(json.dumps(example))
    strict_store = json.loads(json.dumps(store))
    strict_store["issuers"][0]["authority"] = {
        "capabilities": ["reports:read"],
        "actors": ["*"],
    }
    strict["trust_store"] = strict_store

    accept_path = out_dir / "policy-accept.json"
    strict_path = out_dir / "policy-strict-authority.json"
    accept_path.write_text(json.dumps(accept, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    strict_path.write_text(json.dumps(strict, indent=1, sort_keys=True) + "\n", encoding="utf-8")

    accepted, accept_result = run_receiver(
        ["--case", "clean-no-pin", "--policy", str(accept_path)],
        out_dir,
        "accepted",
    )
    refused, strict_result = run_receiver(
        ["--case", "clean-no-pin", "--policy", str(strict_path)],
        out_dir,
        "strict-authority",
    )
    a = (accepted or {}).get("clean-no-pin")
    r = (refused or {}).get("clean-no-pin")
    ok = bool(
        accept_result["exit"] == 0
        and strict_result["exit"] == 0
        and a
        and r
        and a["evidence"]["final_verdict"] == "PASS"
        and r["evidence"]["final_verdict"] == "PASS"
        and a["disposition"] == "ACCEPT_EVIDENCE_ONLY"
        and r["disposition"] == "REFUSE"
        and (r.get("reliance") or {}).get("reason") == "issuer_not_authorized_for_action"
    )
    return ok, {
        "accept": a,
        "refuse": r,
        "accept_exit": accept_result["exit"],
        "refuse_exit": strict_result["exit"],
    }


def attestation_check(out_dir: Path) -> tuple[bool, dict]:
    from dilithium_py.ml_dsa import ML_DSA_87

    from nti_conformance import reliance

    public, secret = ML_DSA_87.keygen()
    key_path = out_dir / "receiver.sk"
    key_path.write_text(secret.hex() + "\n", encoding="utf-8")
    os.chmod(key_path, 0o600)
    rows, result = run_receiver(
        ["--case", "clean-pinned", "--sign-key", str(key_path)],
        out_dir,
        "attested",
    )
    record = (rows or {}).get("clean-pinned")
    verified = bool(record and reliance.verify_attestation(record, public))
    tampered = json.loads(json.dumps(record)) if record else None
    if tampered:
        tampered["disposition"] = "REFUSE"
    rejected = bool(tampered and not reliance.verify_attestation(tampered, public))
    return bool(result["exit"] == 0 and verified and rejected), {
        "verified": verified,
        "tampered_rejected": rejected,
        "receiver_id": (record or {}).get("receiver", {}).get("id"),
        "record_digest": (record or {}).get("record_digest"),
        "attestation": (record or {}).get("attestation"),
    }


def reproduction_check(out_dir: Path) -> tuple[bool, dict]:
    first_rows, first_result = run_receiver(
        ["--case", "clean-pinned"],
        out_dir,
        "reproduce-first",
    )
    first = (first_rows or {}).get("clean-pinned")
    if not first:
        return False, {"first_exit": first_result["exit"]}
    instant = first["evaluation"]["instant"]
    second_rows, second_result = run_receiver(
        ["--case", "clean-pinned", "--evaluate-at", instant],
        out_dir,
        "reproduce-second",
    )
    second = (second_rows or {}).get("clean-pinned")
    ok = bool(
        second
        and second_result["exit"] == 0
        and first["evaluation"]["instant"] == second["evaluation"]["instant"]
        and first["evidence"]["final_verdict"] == second["evidence"]["final_verdict"]
        and first["disposition"] == second["disposition"]
        and first["accepted"] == second["accepted"]
    )
    return ok, {
        "instant": instant,
        "first": {k: first.get(k) for k in ("disposition", "accepted")},
        "second": (second or {}).get("evaluation"),
        "second_disposition": (second or {}).get("disposition"),
    }


def supersession_check(out_dir: Path) -> tuple[bool, dict]:
    first_rows, first_result = run_receiver(["--case", "clean-pinned"], out_dir, "supersede-first")
    first = (first_rows or {}).get("clean-pinned")
    if not first:
        return False, {"first_exit": first_result["exit"]}
    second_rows, second_result = run_receiver(
        ["--case", "clean-pinned", "--supersedes", first["record_digest"]],
        out_dir,
        "supersede-second",
    )
    second = (second_rows or {}).get("clean-pinned")
    ok = bool(
        second
        and second_result["exit"] == 0
        and first.get("supersedes") is None
        and second.get("supersedes") == first["record_digest"]
        and second["record_digest"] != first["record_digest"]
    )
    return ok, {
        "first": first.get("record_digest"),
        "second": (second or {}).get("record_digest"),
        "second_supersedes": (second or {}).get("supersedes"),
    }


def pytest_check(full: bool) -> dict | None:
    if not full:
        return None
    result = command(
        [
            sys.executable,
            "-m",
            "pytest",
            "packages/nti-conformance/tests",
            "packages/nti-three-domain/tests",
            "integrations/agentic-datacenter",
            "tests/three-domain-interop",
            "-q",
            "-rs",
        ]
    )
    entry = check("pytest:python", result)
    match = re.search(r"(\d+) passed(?:, (\d+) skipped)?", result.get("stdout") or "")
    if match:
        entry["passed"] = int(match.group(1))
        entry["skipped"] = int(match.group(2) or 0)
    return entry


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", default="evaluator-result.json", help="result JSON path")
    parser.add_argument("--full", action="store_true", help="also run the Python test suites")
    args = parser.parse_args(argv)

    if sys.version_info < (3, 10):
        print("error: Python 3.10 or newer is required", file=sys.stderr)
        return 2

    checks: list[dict] = []
    with tempfile.TemporaryDirectory(prefix="nti-evaluator-") as directory:
        out_dir = Path(directory)

        checks.extend(manifest_checks())
        state = git_state()
        pin = pin_check(state)
        print(f"[{'ok' if pin['ok'] else 'FAIL'}] {pin['name']}: {pin['detail']}")
        checks.append(pin)

        for name in ("interop/uibc-eight/verify_cases.py", "interop/review-2026-12/verify_cases.py"):
            result = command([sys.executable, str(ROOT / name)])
            checks.append(check(f"fixtures:{name}", result))

        rows, gate_result = run_receiver(
            ["--trust-store", str(ROOT / "interop" / "uibc-eight" / "trust-store.json")],
            out_dir,
            "reference-matrix",
        )
        matrix_ok, differences, expected = compare_expected(rows or {}, out_dir)
        checks.append(
            {
                "name": "receiver:expected-matrix",
                "ok": matrix_ok,
                "command": "receiver.py --trust-store interop/uibc-eight/trust-store.json",
                "exit": gate_result["exit"],
                "detail": expected.get("policy"),
                "differences": differences,
            }
        )

        demo_ok, demo = policy_demo(out_dir)
        checks.append(
            {
                "name": "receiver:two-policies-one-evidence",
                "ok": demo_ok,
                "command": "receiver.py --case clean-no-pin --policy ...",
                "exit": 0 if demo_ok else 1,
                "detail": {
                    "accept": (demo.get("accept") or {}).get("disposition"),
                    "refuse": (demo.get("refuse") or {}).get("disposition"),
                    "refuse_reason": ((demo.get("refuse") or {}).get("reliance") or {}).get("reason"),
                },
            }
        )

        attest_ok, attest = attestation_check(out_dir)
        checks.append(
            {
                "name": "receiver:attestation",
                "ok": attest_ok,
                "command": "receiver.py --case clean-pinned --sign-key ...",
                "exit": 0 if attest_ok else 1,
                "detail": attest,
            }
        )

        supersede_ok, supersede = supersession_check(out_dir)
        checks.append(
            {
                "name": "receiver:supersede-without-editing",
                "ok": supersede_ok,
                "command": "receiver.py --case clean-pinned --supersedes ...",
                "exit": 0 if supersede_ok else 1,
                "detail": supersede,
            }
        )

        reproduce_ok, reproduce = reproduction_check(out_dir)
        checks.append(
            {
                "name": "receiver:reproduce-from-recorded-instant",
                "ok": reproduce_ok,
                "command": "receiver.py --case clean-pinned --evaluate-at ...",
                "exit": 0 if reproduce_ok else 1,
                "detail": reproduce,
            }
        )

        if (pytest_entry := pytest_check(args.full)) is not None:
            checks.append(pytest_entry)

    state = git_state()
    result = {
        "schema": "nti.evaluator.result/1",
        "source_commit": state.get("commit"),
        "working_tree_clean": state.get("clean"),
        "working_tree_status": state.get("status"),
        "environment": {
            "python": sys.version.split()[0],
            "platform": platform.platform(),
            "node": shutil.which("node"),
        },
        "expected_matrix": str(EXPECTED.relative_to(ROOT)),
        "checks": checks,
        "ok": all(entry.get("ok") for entry in checks),
    }
    out = Path(args.out)
    out.write_text(json.dumps(result, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    for entry in checks:
        print(f"[{'ok' if entry.get('ok') else 'FAIL'}] {entry['name']}")
        if entry.get("differences"):
            for difference in entry["differences"]:
                print(f"       {difference}")
    print(f"source commit: {result['source_commit']}")
    print(f"result: {out}")
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
