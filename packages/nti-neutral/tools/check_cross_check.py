"""Fail unless both NTI verifiers ran and agreed on every vector.

A cross-check that silently degrades into one verifier is worse than no
cross-check, so the CI job asserts the coverage as well as the agreement.
"""

from __future__ import annotations

import json
import sys

FORMAT = "nti-wimse-receipt"


def main(path):
    report = json.load(open(path, encoding="utf-8"))
    problems = report["findings"]["mismatch"] + report["findings"]["disagreement"]
    if problems:
        print(json.dumps(problems, indent=2))
        return 1
    decided = {
        name
        for row in report["rows"]
        if row["format"] == FORMAT
        for name, result in row["results"].items()
        if result["verdict"] != "unsupported"
    }
    if decided != {"python", "typescript"}:
        print(f"only these verifiers ran: {sorted(decided) or 'none'}", file=sys.stderr)
        return 1
    print(f"both verifiers ran and agreed on {report['vectors']} vectors")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else "report.json"))
