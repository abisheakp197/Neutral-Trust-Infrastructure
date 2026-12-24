"""Run the REHT (#161) case matrix against one verifier build.

    python run_matrix.py --python /path/to/python --label source-main
    python run_matrix.py --python /tmp/venv-051/bin/python --label published-0.5.1

The receipts are REHT's, vendored byte for byte from rrglab/heimel at the commit in
inputs/PROVENANCE.md. The one fixture this script generates is the missing-reference
case, which no published artefact covers; it is signed with a throwaway key that is
written next to it, so the case can be re-run without this script.

Nothing here decides what a correct answer is. Each case states an expectation, the
script records what happened, and a disagreement is printed, not smoothed over.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
KEY = ROOT / "interop" / "external" / "njal-2026-12" / "vectors" / "keys" / "NJAL-EX-01.pub"
GENERATED = HERE / "generated"

AUTHORISED = "595fed117dd510e0bf2206473cef44c8db6d19919ebe9002a8de88967bf1b0f1"
MUTATED = "74e3709a5c514b22d50473e3fe2947447a013dad243b7d2ad6aaa1182a4d64ad"

CASES = [
    ("c1 mutated after signing", "inputs/njal-c1-mutated-after-signing.json", [], "FAIL", 1),
    ("c2 gate signed the mutated effect", "inputs/njal-c2-signed-over-mutation.json", [], "PASS", 0),
    ("c2 + authoriser bound digest", "inputs/njal-c2-signed-over-mutation.json",
     ["--expected-payload-hash", AUTHORISED], "FAIL", 1),
    ("c2 + the receipt's own digest", "inputs/njal-c2-signed-over-mutation.json",
     ["--expected-payload-hash", MUTATED], "PASS", 0),
    ("c2 + malformed digest", "inputs/njal-c2-signed-over-mutation.json",
     ["--expected-payload-hash", "not-a-digest"], "INCONCLUSIVE", 2),
    ("c3 authorised retry", "inputs/njal-c3-authorized-retry.json", [], "PASS", 0),
    ("d sealed, zero arrivals", "inputs/njal-d-sealed-zero-arrivals.json", [], "FAIL", 1),
    ("e no observation", "inputs/njal-e-no-observation.json", [], "INCONCLUSIVE", 2),
    ("e no observation + digest", "inputs/njal-e-no-observation.json",
     ["--expected-payload-hash", AUTHORISED], "INCONCLUSIVE", 2),
    ("missing reference: signed without payload_hash", "generated/no-payload-hash.json", [], "INCONCLUSIVE", 2),
    ("missing reference: signed without payload_hash + digest", "generated/no-payload-hash.json",
     ["--expected-payload-hash", AUTHORISED], "INCONCLUSIVE", 2),
]


def build_missing_reference() -> dict:
    """A genuine receipt that carries no action.payload_hash.

    Built here rather than mutated, because a mutation breaks the signature and the
    case is about a *valid* receipt whose effect cannot be compared with anything.
    """
    sys.path.insert(0, str(ROOT / "integrations" / "agentic-datacenter"))
    import nti_receipt
    from ube_foundation import PqcKeyPair

    GENERATED.mkdir(exist_ok=True)
    receipt_path = GENERATED / "no-payload-hash.json"
    key_path = GENERATED / "no-payload-hash.pub"
    if receipt_path.exists() and key_path.exists():
        return {"receipt": str(receipt_path.relative_to(HERE)), "key": str(key_path.relative_to(HERE))}

    key = PqcKeyPair()
    receipt = nti_receipt.build_v4(
        action={
            "actor": "agent:justtp-workload-1@org:reht",
            "capability_id": "permit:permit-1",
            "capability_token_ref": "wag:session-1",
            "payload_hash": AUTHORISED,
            "signer_id": "org:reht-receiver",
        },
        decision="Allow",
        observed_status={
            "reported_mode": "status_read",
            "reason_code": "executed",
            "source_id": "receiver:justtp:reht",
            "response_digest": "e1f625edb010dcae28cbfc60a698c1171d60d0cf26749cb87271c2f11e8f8e30",
            "revoked_at": None,
            "recorded_at": "2026-12-18T13:10:00Z",
        },
        signing_key=key,
        receipt_id="5f2c1a10-0009-4000-8000-000000000161",
        issued_at="2026-12-18T13:10:01Z",
    )
    # Drop the field and re-sign: the builder refuses this shape, and the case is
    # precisely a *validly signed* receipt whose effect cannot be compared.
    del receipt["action"]["payload_hash"]
    receipt["merkle_root"] = nti_receipt.merkle_root(nti_receipt.v4_leaves(
        receipt["action"], receipt["decision"], receipt["observed_status"],
        receipt["receipt_id"], receipt["issued_at"],
    ))
    body = {key: value for key, value in receipt.items() if key != "signature"}
    receipt["signature"] = {"alg": "ML-DSA-87", "value": key.sign(nti_receipt.canonical_bytes(body))}
    receipt_path.write_text(json.dumps(receipt, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    key_path.write_text(key.public_key_hex() + "\n", encoding="utf-8")
    return {"receipt": str(receipt_path.relative_to(HERE)), "key": str(key_path.relative_to(HERE))}


def run(python: str, receipt: pathlib.Path, extra: list[str], public_key: pathlib.Path) -> dict:
    completed = subprocess.run(
        [python, "-m", "nti_conformance.cli", "--receipt", str(receipt), "--public-key", str(public_key), *extra],
        capture_output=True, text=True, cwd=ROOT,
    )
    lines = (completed.stdout + completed.stderr).strip().splitlines()
    head = lines[0] if lines else ""
    verdict = head.split(":")[0] if head else ""
    if verdict not in ("PASS", "FAIL", "INCONCLUSIVE"):
        verdict = "REFUSED" if "unrecognized arguments" in (completed.stdout + completed.stderr) else verdict or "ERROR"
    return {
        "verdict": verdict,
        "exit": completed.returncode,
        "stdout": completed.stdout,
        "stderr": completed.stderr.strip(),
        "reasons": [line.strip() for line in lines if line.strip().startswith("FAIL ") or "INCONCLUSIVE" in line and ":" in line][:4],
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--python", required=True)
    parser.add_argument("--label", required=True)
    parser.add_argument("--out", default=None)
    args = parser.parse_args()

    generated = build_missing_reference()
    version = subprocess.run(
        [args.python, "-c", "import nti_conformance,sys;print(getattr(nti_conformance,'__version__','?'))"],
        capture_output=True, text=True,
    ).stdout.strip()

    results = {"label": args.label, "python": args.python, "nti_conformance_version": version, "cases": [], "agreements": 0, "disagreements": 0}
    for name, relative, extra, expected, expected_exit in CASES:
        receipt = HERE / relative
        key = KEY
        if relative.startswith("generated/"):
            key = HERE / generated["key"]
        outcome = run(args.python, receipt, extra, key)
        agreed = outcome["verdict"] == expected and outcome["exit"] == expected_exit
        results["cases"].append({
            "case": name,
            "receipt": relative,
            "extra_args": extra,
            "expected": {"verdict": expected, "exit": expected_exit},
            "observed": outcome,
            "agrees": agreed,
        })
        results["agreements" if agreed else "disagreements"] += 1

    if args.out:
        pathlib.Path(args.out).write_text(json.dumps(results, indent=1) + "\n", encoding="utf-8")

    print(f"{args.label}: nti-conformance {version}, {results["agreements"]} agree, {results["disagreements"]} disagree")
    for case in results["cases"]:
        flag = "ok  " if case["agrees"] else "DIFF"
        print(f"  {flag} {case['case']:48} {case['observed']['verdict']:12} exit {case['observed']['exit']} (expected {case['expected']['verdict']}, {case['expected']['exit']})")
    return 0 if results["disagreements"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
