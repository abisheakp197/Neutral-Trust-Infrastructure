#!/usr/bin/env python3
"""Three ways a receipt fails, and what nti-conformance says about each.

    python negative_cases.py          # table
    python negative_cases.py --json   # machine-readable, checked by test_demo.py

Every case is the clean receipt with one thing changed and the signature left
alone. Re-signing is not possible for an attacker who does not hold the key, and
a verifier that only checks the signature would accept all three.
"""
from __future__ import annotations

import argparse
import copy
import json
import sys
from pathlib import Path

import demo

HERE = Path(__file__).resolve().parent
TABLE = json.loads((HERE / "cases.json").read_text())
REQUIRED_KEYS = ("integrity_verdict", "authority_verdict", "final_verdict")


def variants(base: dict) -> dict[str, dict]:
    tampered_digest = copy.deepcopy(base)
    tampered_digest["receiver_observation"]["response_digest"] = demo.sha256_hex(
        b"a response the receiver did not observe")

    tampered_payload = copy.deepcopy(base)
    tampered_payload["action"]["payload_hash"] = demo.sha256_hex(
        b"an effect that was never authorised")

    missing = copy.deepcopy(base)
    missing.pop("receiver_observation", None)

    return {
        "clean": base,
        "tampered-response-digest": tampered_digest,
        "tampered-payload-hash": tampered_payload,
        "missing-observation": missing,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--json", action="store_true", dest="as_json")
    parser.add_argument("--work", default=str(demo.WORK / "negative"))
    args = parser.parse_args(argv)

    work = Path(args.work)
    work.mkdir(parents=True, exist_ok=True)
    key = demo.PqcKeyPair()
    public_key_path = work / "signer.pub"
    public_key_path.write_text(key.public_key_hex() + "\n")

    call = demo.mcp_call(url=demo.URL, downstream=None, work=work)
    server = call["server_info"]
    base = demo.build_receipt(
        response=call["response"], call_id=demo.CALL_ID, url=demo.URL, key=key,
        source_version=f"{server['name']}/{server['version']}",
    )

    results: dict[str, dict] = {}
    ok = True
    for name, receipt in variants(base).items():
        path = work / f"{name}.json"
        path.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n")
        code, verdict = demo.verify(path, public_key_path)
        absent = [k for k in REQUIRED_KEYS if k not in verdict]
        expected = TABLE[name]
        matched = (verdict.get("final_verdict") == expected["final_verdict"]
                   and code == expected["exit"]
                   and verdict.get("integrity_verdict") == expected["integrity_verdict"]
                   and verdict.get("authority_verdict") == expected["authority_verdict"]
                   and not absent)
        results[name] = {
            "integrity_verdict": verdict.get("integrity_verdict"),
            "authority_verdict": verdict.get("authority_verdict"),
            "final_verdict": verdict.get("final_verdict"),
            "exit": code,
            "separate_verdict_keys": not absent,
            "expected": expected,
            "ok": matched,
        }
        ok = ok and matched

    if args.as_json:
        print(json.dumps(results, indent=2, sort_keys=True))
    else:
        print(f"{'case':26} {'integrity':13} {'authority':12} {'final':13} exit")
        print("-" * 78)
        for name, row in results.items():
            mark = "" if row["ok"] else "   MISMATCH"
            print(f"{name:26} {row['integrity_verdict']:13} {row['authority_verdict']:12} "
                  f"{row['final_verdict']:13} {row['exit']}{mark}")
        print("\nintegrity, authority and final are reported separately by --json "
              f"in all {len(results)} cases")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
