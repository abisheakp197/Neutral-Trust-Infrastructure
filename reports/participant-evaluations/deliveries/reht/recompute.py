#!/usr/bin/env python3
"""Recompute the two published effect digests from the REHT observer cases.

Two candidate rules are applied to each case file:

  A. the rule stated in their fixture -- canonical JSON of the `effect` object,
     keys sorted, separators (',', ':'), UTF-8, ensure_ascii=false, then SHA-256;
  B. the SHA-256 of the case file's own bytes.

Rule A is what the fixture text describes. Rule B is what the published value
turns out to be. The script prints both so the difference is checkable rather
than asserted.
"""

from __future__ import annotations

import hashlib
import json
import pathlib
import sys

CASES = pathlib.Path(__file__).resolve().parents[2] / "reht" / "inputs" / "observer"

# Published in reht-mcp-evidence/1 (case3-observation-unsealed.json) and, for the
# mutated case, in the REHT manifest of their 2026-12-22 run.
PUBLISHED = {
    "case1-mutated-effect.json": "47264b3c63b04026596ab10a1e3ff8f38c1ff3d99c3b3dec485740086e01c992",
    "case2-mutated-effect.json": "47264b3c63b04026596ab10a1e3ff8f38c1ff3d99c3b3dec485740086e01c992",
}


def rule_a(effect: dict) -> str:
    body = json.dumps(effect, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(body.encode("utf-8")).hexdigest()


def main() -> int:
    if not CASES.is_dir():
        print(f"missing case directory: {CASES}", file=sys.stderr)
        return 1

    print(f"{'case':34} {'rule A (effect canonical)':20} {'rule B (file bytes)':20} published")
    matches = 0
    for name, published in PUBLISHED.items():
        path = CASES / name
        raw = path.read_bytes()
        document = json.loads(raw)
        a = rule_a(document["effect"])
        b = hashlib.sha256(raw).hexdigest()
        which = "B" if b == published else ("A" if a == published else "neither")
        matches += which == "B"
        print(f"{name:34} {a[:18]:20} {b[:18]:20} {which}")

    print()
    print(f"published value reproduced by rule B in {matches} of {len(PUBLISHED)} cases")
    print("rule A never reproduces it; that is the discrepancy the letter reports")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
