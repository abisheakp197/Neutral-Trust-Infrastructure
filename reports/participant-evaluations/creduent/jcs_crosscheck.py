#!/usr/bin/env python3
"""Check the NTI JCS canonicaliser against an RFC 8785 implementation.

    .venv/bin/python reports/participant-evaluations/creduent/jcs_crosscheck.py

Uses the shared 15-case canonicalisation set in
`interop/external/njal-2026-12/vectors/canonicalization-vectors.json` and compares three
independent producers of the bytes:

  * `nti_conformance.jcs.canonicalize` — the implementation under test;
  * `jcs` (PyPI) — the oracle already used by `packages/nti-conformance/tests/test_jcs.py`;
  * `rfc8785` (Trail of Bits) — a separate RFC 8785 implementation.

Exit 0 means all three agree with each other and with the case's expected string.
Exit 64 means `rfc8785` is not installed; install it with `pip install rfc8785`.
"""
from __future__ import annotations

import json
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
REPO = HERE.parents[2]
VECTORS = REPO / "interop" / "external" / "njal-2026-12" / "vectors" / "canonicalization-vectors.json"


def as_text(value) -> str:
    return value.decode("utf-8") if isinstance(value, bytes) else value


def main() -> int:
    try:
        import jcs as jcs_oracle
        import rfc8785
    except ImportError as exc:  # pragma: no cover - depends on the environment
        print(f"{exc}; install the cross-check dependencies: pip install jcs rfc8785", file=sys.stderr)
        return 64

    from nti_conformance import jcs as nti_jcs

    cases = json.loads(VECTORS.read_text(encoding="utf-8"))["canonicalize"]
    print(f"{'case':30} {'nti==rfc8785':13} {'jcs==rfc8785':13} expected")
    mismatches = 0
    for case in cases:
        document = json.loads(case["input"])
        nti = as_text(nti_jcs.canonicalize(document))
        oracle = as_text(jcs_oracle.canonicalize(document))
        reference = as_text(rfc8785.dumps(document))
        nti_ok = nti == reference
        oracle_ok = oracle == reference
        expected_ok = reference == case["expected"]
        if not (nti_ok and oracle_ok and expected_ok):
            mismatches += 1
        print(f"{case['id']:30} {str(nti_ok):13} {str(oracle_ok):13} {expected_ok}")

    print()
    print(f"{len(cases)} cases, {mismatches} mismatching")
    print("rfc8785 0.1.4 (Trail of Bits) is a separate RFC 8785 implementation, not our oracle")
    return 0 if mismatches == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
