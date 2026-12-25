#!/usr/bin/env python3
"""Generate byte variants of the pinned VATE receipt and run the pinned verifier.

Only `merkle_proof` changes. The ML-DSA-87 signature covers the delegation root,
not the proof, so every variant remains a validly signed receipt. A variant is
accepted or rejected by the proof check, not by the signature.
"""
from __future__ import annotations

import copy
import hashlib
import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
RECEIPT = HERE / "fixtures" / "nti_receipt.json"
VERIFIER = HERE / "fixtures" / "verify_receipt.py"
VARIANTS = HERE / "variants"
RESULTS = HERE / "results" / "variants.json"
DOMAIN_NODE = b"nti-delegation-node-v1:"


def hash_node(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(DOMAIN_NODE + left + right).digest()


def fold(receipt: dict, siblings: list[dict]) -> str | None:
    """The receipt's reading: a promoted entry advances the accumulator unchanged."""
    acc = bytes.fromhex(receipt["merkle_proof"]["leaf_sha256"])
    for sibling in siblings:
        value = bytes.fromhex(sibling["sha256"])
        position = sibling["position"]
        if position == "promoted":
            if value != acc:
                return None
            continue
        if position == "left":
            acc = hash_node(value, acc)
        elif position == "right":
            acc = hash_node(acc, value)
        else:
            return None
    return acc.hex()


def variants(receipt: dict):
    siblings = receipt["merkle_proof"]["siblings"]
    promoted, left = siblings
    yield "honest", copy.deepcopy(siblings), "the receipt as published", "PASS"
    yield (
        "standard-proof",
        [copy.deepcopy(left)],
        "the RFC 6962 proof with the promoted entry removed",
        "PASS",
    )
    yield (
        "promoted-repeated",
        [copy.deepcopy(promoted), copy.deepcopy(promoted), copy.deepcopy(left)],
        "a second no-op promoted entry; still folds",
        "PASS",
    )
    yield (
        "siblings-reversed",
        [copy.deepcopy(left), copy.deepcopy(promoted)],
        "promoted moved after the real sibling",
        "FAIL",
    )
    yield (
        "promoted-as-ordinary-left",
        [{"position": "left", "sha256": promoted["sha256"]}, copy.deepcopy(left)],
        "the promoted entry treated as a real sibling",
        "FAIL",
    )
    yield (
        "left-dropped",
        [copy.deepcopy(promoted)],
        "only the no-op entry remains",
        "FAIL",
    )
    yield (
        "promoted-value-forged",
        [{"position": "promoted", "sha256": "00" * 32}, copy.deepcopy(left)],
        "a promoted entry that is not the accumulator",
        "FAIL",
    )


def run_verifier(path: Path) -> tuple[int, str]:
    completed = subprocess.run(
        [sys.executable, str(VERIFIER), str(path)], capture_output=True, text=True
    )
    result = next(
        (line.strip() for line in completed.stdout.splitlines() if line.startswith("RESULT:")),
        "no RESULT line",
    )
    return completed.returncode, result


def main() -> int:
    receipt = json.loads(RECEIPT.read_text(encoding="utf-8"))
    VARIANTS.mkdir(exist_ok=True)
    records = []
    mismatches = 0
    print(f"receipt: {RECEIPT.relative_to(HERE)}")
    print(f"verifier: {VERIFIER.relative_to(HERE)}")
    print(f"{'variant':28} {'sha256':10} {'fold':5} {'exit':4} {'expected':8} result")
    for name, siblings, description, expected in variants(receipt):
        candidate = copy.deepcopy(receipt)
        candidate["merkle_proof"]["siblings"] = siblings
        path = VARIANTS / f"{name}.json"
        path.write_text(json.dumps(candidate, indent=1) + "\n", encoding="utf-8")
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        folded = fold(candidate, siblings)
        matches = folded == candidate["merkle_proof"]["root_sha256"]
        code, result = run_verifier(path)
        actual = "PASS" if code == 0 else "FAIL" if code == 1 else "INCONCLUSIVE"
        status = "MATCH" if actual == expected else "MISMATCH"
        if status != "MATCH":
            mismatches += 1
        records.append(
            {
                "variant": name,
                "file": str(path.relative_to(HERE)),
                "sha256": digest,
                "description": description,
                "folds_to_declared_root": matches,
                "exit": code,
                "verdict": actual,
                "expected": expected,
                "status": status,
                "result": result,
            }
        )
        print(
            f"{name:28} {digest[:10]:10} {str(matches):5} {code:<4} {expected:8} {status}"
        )
    RESULTS.parent.mkdir(exist_ok=True)
    RESULTS.write_text(json.dumps(records, indent=2) + "\n", encoding="utf-8")
    print(f"\nmismatches={mismatches}")
    return 1 if mismatches else 0


if __name__ == "__main__":
    sys.exit(main())
