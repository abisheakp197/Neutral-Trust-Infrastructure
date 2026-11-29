"""Run agentic-datacenter's published mandate vectors against this port.

Their vectors are the rule stated as data: each case gives statements, issuers,
sometimes the times the site first saw each statement, and the answer every
query must get. A port that answers them all is a port that agrees with the
reference implementation on every case its authors thought worth writing down.

    python mandates_vectors.py                       # both files, if present
    python mandates_vectors.py path/to/vectors.json

Exit status is 0 only when every query matches. The files are not vendored here:
fetch them from agentic-datacenter at the commit you are testing against, so the
comparison names a revision rather than "some vectors".

    docs/reference/mandate-vectors.json
    docs/reference/mandate-vectors-grant-bound.json
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import mandates

DEFAULT_FILES = (
    "mandate-vectors.json",
    "mandate-vectors-grant-bound.json",
)


def run(path: Path) -> tuple[int, int, list[str]]:
    """Return (queries, wrong, complaints) for one vectors file."""
    vectors = json.loads(path.read_text(encoding="utf-8"))
    total = wrong = 0
    complaints: list[str] = []
    for case in vectors["cases"]:
        model = case.get("model", mandates.HOLDINGS)
        first_seen = case.get("first_seen_ms")
        for query in case["queries"]:
            finding = mandates.current(
                case["statements"],
                case["issuers"],
                case["principal"],
                query["contract"],
                query["time_ms"],
                first_seen,
                model=model,
            )
            got = {
                "established": finding.established,
                "holds": finding.holds,
                "kind": finding.kind,
            }
            total += 1
            if got != query["expect"]:
                wrong += 1
                complaints.append(
                    f"{path.name}: {case['name']} ({model}) at {query['time_ms']} ms, "
                    f"{query['contract']}: {got} != {query['expect']}"
                )
    return total, wrong, complaints


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("files", nargs="*", help="vectors JSON; default: the two published files")
    args = parser.parse_args()

    paths = [Path(name) for name in args.files] if args.files else [
        Path(name) for name in DEFAULT_FILES
    ]
    present = [path for path in paths if path.exists()]
    if not present:
        print(
            "no vectors found: fetch docs/reference/mandate-vectors.json and "
            "docs/reference/mandate-vectors-grant-bound.json from agentic-datacenter",
            file=sys.stderr,
        )
        return 2

    total = wrong = 0
    complaints: list[str] = []
    for path in present:
        queries, misses, why = run(path)
        total += queries
        wrong += misses
        complaints.extend(why)
        print(f"{path.name}: {queries - misses} of {queries} queries right")
    for line in complaints:
        print(f"WRONG {line}")
    print(f"\n{total - wrong} of {total} queries right")
    return 0 if wrong == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
