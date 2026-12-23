"""python -m nti_neutral --vectors DIR [--json]"""

from __future__ import annotations

import argparse
import json
import os
import sys

from . import matrix

EXIT_USAGE = 64
EXIT_MALFORMED = 65
DEFAULT_VECTORS = os.path.join("interop", "neutral-vectors")


def _transition(path):
    from . import transition

    try:
        with open(path, encoding="utf-8") as handle:
            statement = json.load(handle)
    except (OSError, ValueError) as exc:
        print(f"cannot read {path}: {exc}", file=sys.stderr)
        return EXIT_MALFORMED
    result = transition.verify(statement)
    print(f"{result.verdict}: {'; '.join(result.reasons) if result.reasons else 'both sides endorse the new key'}")
    if result.verdict == "accept":
        return 0
    return 1 if result.verdict == "reject" else 2


def main(argv=None):
    parser = argparse.ArgumentParser(prog="nti-neutral", description="verify receipts from several formats")
    parser.add_argument("--vectors", default=DEFAULT_VECTORS, help="directory of vector files")
    parser.add_argument("--json", action="store_true", help="print the report as JSON")
    parser.add_argument("--fail-on-gap", action="store_true",
                        help="exit 2 when a format has only one verifier")
    parser.add_argument("--transition", metavar="FILE", help="verify a key-transition statement and exit")
    parser.add_argument("--version", action="store_true")
    args = parser.parse_args(argv)

    if args.version:
        print("0.1.0")
        return 0
    if args.transition:
        return _transition(args.transition)
    if not os.path.isdir(args.vectors):
        print(f"no vector directory at {args.vectors}", file=sys.stderr)
        return EXIT_USAGE
    try:
        vectors = matrix.load_vectors(args.vectors)
    except (OSError, ValueError) as exc:
        print(str(exc), file=sys.stderr)
        return EXIT_MALFORMED
    if not vectors:
        print(f"{args.vectors} holds no vectors", file=sys.stderr)
        return EXIT_USAGE

    report = matrix.run(vectors)
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        matrix.render(report, sys.stdout)
    return matrix.exit_code(report, fail_on_gap=args.fail_on_gap)


if __name__ == "__main__":
    sys.exit(main())
