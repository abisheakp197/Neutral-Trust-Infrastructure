"""Run agentic-datacenter's published action-authorization vectors against this port.

    python authorizations_vectors.py                 # action-authorization-vectors.json
    python authorizations_vectors.py path/to/file.json

Exit status is 0 only when every query matches. Fetch the file from
agentic-datacenter at the commit you are testing against rather than vendoring
it, so the comparison names a revision:

    docs/reference/action-authorization-vectors.json
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import authorizations

DEFAULT_FILE = "action-authorization-vectors.json"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file", nargs="?", default=DEFAULT_FILE)
    args = parser.parse_args()

    path = Path(args.file)
    if not path.exists():
        print(
            f"no vectors at {path}: fetch docs/reference/{DEFAULT_FILE} from agentic-datacenter",
            file=sys.stderr,
        )
        return 2

    vectors = json.loads(path.read_text(encoding="utf-8"))
    signers, given = vectors["signers"], vectors["authorizations"]
    total = wrong = 0
    for query in vectors["queries"]:
        # A query may say which authorizations were presented; without that, all of them.
        presented = query.get("presented")
        if presented is not None:
            offered = [a for a in given if a.get("id") in set(presented)]
        else:
            offered = list(given)
        held, why = authorizations.find(
            offered,
            signers,
            query["principal"],
            query["contract_id"],
            query["arguments"],
            query["now_ms"],
            query.get("used", ()),
        )
        got = {"holds": held, "why": why}
        total += 1
        if got != query["expected"]:
            wrong += 1
            print(f"WRONG {query['title']}: {got} != {query['expected']}")
    print(f"{total - wrong} of {total} queries right")
    return 0 if wrong == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
