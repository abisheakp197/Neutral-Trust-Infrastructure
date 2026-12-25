#!/usr/bin/env python3
"""Recompute the effect digests in the REHT fixtures, under both candidate rules.

    .venv/bin/python reports/participant-evaluations/reht/recompute.py

Rule A: SHA-256 of the canonical effect object — keys sorted, separators (',', ':'),
UTF-8, ensure_ascii=false. This is the rule the six-vector fixture states for
`effect_digest`.

Rule B: SHA-256 of the exact case-file bytes. This is what the 2026-12-22 observer
does, and its `observer.py` says so ("Njål's pins, SHA-256 over the exact file bytes").

Exit 0 means every published value reproduced under the rule named beside it.
"""
from __future__ import annotations

import hashlib
import json
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
OBSERVER = HERE / "inputs" / "observer"
SIX_VECTORS = HERE / "inputs" / "reht-six-vectors.fixture.json"


def canonical_effect(path: pathlib.Path) -> tuple[str, bytes]:
    effect = json.loads(path.read_text(encoding="utf-8"))["effect"]
    return canonical_effect_from(effect)


def file_digest(path: pathlib.Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def published_observation() -> str:
    doc = json.loads((OBSERVER / "case3-observation-unsealed.json").read_text())
    return doc["observed_effect_digest"]


def six_vector_digest() -> tuple[str, str]:
    doc = json.loads(SIX_VECTORS.read_text())
    stated = doc["canonicalization"]["authorized_effect_digest"]
    digest, preimage = canonical_effect_from(doc["canonicalization"]["authorized_effect"])
    return digest, stated


def canonical_effect_from(effect: dict) -> tuple[str, bytes]:
    preimage = json.dumps(
        effect, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    return hashlib.sha256(preimage).hexdigest(), preimage


def main() -> int:
    observed = published_observation()
    authorizer = json.loads(
        (HERE / "inputs" / "observer" / "case2-authorised-baseline-effect.json").read_text()
    )
    baseline_rule_b = file_digest(OBSERVER / "case2-authorised-baseline-effect.json")

    rows = []
    for name in ("case1-mutated-effect.json", "case2-mutated-effect.json"):
        path = OBSERVER / name
        rule_a, _ = canonical_effect(path)
        rows.append((name, rule_a, file_digest(path), "-"))
    rule_a_base, _ = canonical_effect(OBSERVER / "case2-authorised-baseline-effect.json")
    rows.append(
        (
            "case2-authorised-baseline-effect.json",
            rule_a_base,
            baseline_rule_b,
            "authorizer-bound",
        )
    )

    print(f"{'case':38} {'rule A (canonical effect)':26} {'rule B (file bytes)':20} role")
    for name, rule_a, rule_b, role in rows:
        print(f"{name:38} {rule_a[:24]:26} {rule_b[:20]:20} {role}")

    six_digest, six_stated = six_vector_digest()
    print()
    print(f"observed_effect_digest (case3)     {observed}")
    print(f"authorizer-bound digest            {baseline_rule_b}")
    print(f"six-vector effect_digest, rule A   {six_digest}")
    print(f"six-vector effect_digest, stated   {six_stated}")

    checks = {
        "observed == rule B of the mutant case files": observed
        == file_digest(OBSERVER / "case1-mutated-effect.json")
        == file_digest(OBSERVER / "case2-mutated-effect.json"),
        "authorizer-bound == rule B of the baseline": baseline_rule_b
        == file_digest(OBSERVER / "case2-authorised-baseline-effect.json"),
        "rule A does not reproduce observed": observed != rows[0][1],
        "six-vector rule A reproduces its stated value": six_digest == six_stated,
        "baseline effect is the authorised 100, not the 1000": authorizer["effect"]["amount"]
        == 100,
    }
    print()
    for label, ok in checks.items():
        print(f"{'PASS' if ok else 'FAIL'}  {label}")
    return 0 if all(checks.values()) else 1


if __name__ == "__main__":
    raise SystemExit(main())
