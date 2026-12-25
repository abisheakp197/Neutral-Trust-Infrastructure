#!/usr/bin/env python3
"""Run the shipped VATE verifier over byte variants of the pinned recovery receipt.

The variants change only `merkle_proof`; the signature covers `delegation_chain_root`, not the
proof, so a proof variant is still a validly signed receipt. The table shows which variants the
shipped verifier accepts.
"""
import copy
import hashlib
import json
import pathlib
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve()
ROOT = HERE.parents[4]
RECEIPT = ROOT / "conformance/vate-recovery/nti_receipt.json"
VERIFIER = ROOT / "conformance/vate-recovery/verify_receipt.py"
DOMAIN_LEAF = b"nti-delegation-leaf-v1:"
DOMAIN_NODE = b"nti-delegation-node-v1:"


def hash_node(left, right):
    return hashlib.sha256(DOMAIN_NODE + left + right).digest()


def fold(receipt, siblings):
    """The receipt's own reading: promoted advances the accumulator unchanged."""
    proof = receipt["merkle_proof"]
    acc = bytes.fromhex(proof["leaf_sha256"])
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


def variants(receipt):
    siblings = receipt["merkle_proof"]["siblings"]
    promoted, left = siblings
    yield "honest", copy.deepcopy(siblings), "the receipt as published"
    yield "standard proof", [copy.deepcopy(left)], "the RFC 6962 proof with the promoted entry removed"
    yield ("promoted repeated",
           [copy.deepcopy(promoted), copy.deepcopy(promoted), copy.deepcopy(left)],
           "a second no-op promoted entry; still folds")
    yield "siblings reversed", [copy.deepcopy(left), copy.deepcopy(promoted)], "promoted moved after the real sibling"
    yield "promoted as ordinary left", [
        {"position": "left", "sha256": promoted["sha256"]},
        copy.deepcopy(left),
    ], "the promoted entry treated as a real sibling"
    yield "left dropped", [copy.deepcopy(promoted)], "only the no-op entry remains"
    yield "promoted value forged", [
        {"position": "promoted", "sha256": "00" * 32},
        copy.deepcopy(left),
    ], "a promoted entry that is not the accumulator"


def run_verifier(receipt):
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as handle:
        json.dump(receipt, handle, indent=1)
        path = handle.name
    try:
        completed = subprocess.run(
            [sys.executable, str(VERIFIER), path],
            capture_output=True, text=True,
        )
    except FileNotFoundError as exc:
        return None, f"could not start verifier: {exc}"
    finally:
        pathlib.Path(path).unlink(missing_ok=True)
    result = next((line.strip() for line in completed.stdout.splitlines()
                   if line.startswith("RESULT:")), "no RESULT line")
    return completed.returncode, result


def main():
    receipt = json.loads(RECEIPT.read_text())
    print(f"receipt: {RECEIPT.relative_to(ROOT)}")
    print(f"verifier: {VERIFIER.relative_to(ROOT)}")
    print(f"{'variant':30} {'fold==root':11} {'exit':4} result")
    for name, siblings, description in variants(receipt):
        candidate = copy.deepcopy(receipt)
        candidate["merkle_proof"]["siblings"] = siblings
        folded = fold(candidate, siblings)
        matches = str(folded == candidate["merkle_proof"]["root_sha256"]).lower()
        code, result = run_verifier(candidate)
        print(f"{name:30} {matches:11} {str(code):4} {result}")
        print(f"  {description}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
