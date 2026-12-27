"""A receiver turning evidence verdicts into its own gate dispositions.

The verifier answers a question about bytes: `PASS`, `FAIL` or `INCONCLUSIVE`.
Whether a gate admits, holds or refuses is the receiver's policy, and this file
is one such policy written out. It is deliberately stricter than the verdict:

* a `PASS` from a party the receiver has pinned is `ACCEPT_EVIDENCE_ONLY` -- the
  bytes are that party's, and permission is a separate claim the receipt may not
  have made;
* a `PASS` from a party the receiver has not pinned is `HOLD`, because intact
  bytes with an unknown author are not an admission;
* `INCONCLUSIVE` is `HOLD` and `FAIL` is `REFUSE`.

Nothing here re-derives a verdict. It reads the verifier's report and applies
the policy, so a reader can see exactly where the evidence ends and the policy
begins. Run from the repository root:

    .venv/bin/python interop/uibc-eight/receiver.py
"""

from __future__ import annotations

import argparse
import json
import pathlib
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
REVIEW = HERE.parent / "review-2026-12"

ACCEPT = "ACCEPT_EVIDENCE_ONLY"
HOLD = "HOLD"
REFUSE = "REFUSE"

# The receiver's keyring: one key, the party it is willing to hear from. The pin
# is not read from the evidence. A case that pins nothing is a case where this
# receiver was given no identity to check, which is why it holds rather than
# admits.
KEYRING = HERE / "keys" / "VICTIM.pub"

# The two halt cases, which this receiver reads as a gate: a refusal that was
# honoured is admissible evidence, and a refusal that was breached is not.
ARRIVAL_CASES = (
    ("deny-sealed-zero-arrivals", "Deny over a sealed window with no arrival"),
    ("deny-with-arrival", "Deny over a sealed window with one arrival"),
)


def verifier_report(receipt: pathlib.Path, key: pathlib.Path, extra: list[str]) -> dict:
    command = [
        sys.executable,
        "-m",
        "nti_conformance.cli",
        "--receipt",
        str(receipt),
        "--public-key",
        str(key),
        "--json",
        *extra,
    ]
    completed = subprocess.run(command, capture_output=True, text=True)
    if completed.returncode not in (0, 1, 2):
        raise SystemExit(completed.stderr.strip() or f"verifier exited {completed.returncode}")
    return json.loads(completed.stdout)


def disposition(report: dict) -> str:
    verdict = report["final_verdict"]
    if verdict == "FAIL":
        return REFUSE
    if verdict == "INCONCLUSIVE":
        return HOLD
    dimensions = ((report.get("claims") or {}).get("dimensions") or {})
    identity = (dimensions.get("signer_identity") or {}).get("state")
    return ACCEPT if identity == "established" else HOLD


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    parser.add_argument(
        "--pin",
        default=None,
        help="a key id this receiver expects in every case, overriding the per-case configuration",
    )
    args = parser.parse_args(argv)

    cases = {k: v for k, v in json.loads((HERE / "cases.json").read_text(encoding="utf-8")).items() if not k.startswith("_")}
    rows = []
    for name, case in cases.items():
        # Each case carries the trust configuration it is about. A receiver that
        # pinned a key in every case could not show what "nothing pinned" does,
        # so the scenario supplies the argument and the policy supplies the
        # disposition.
        extra = ["--signer-key-id", args.pin] if args.pin else list(case.get("args") or [])
        report = verifier_report(HERE / case["receipt"], KEYRING, extra)
        rows.append(
            {
                "case": name,
                "verdict": report["final_verdict"],
                "reasons": report.get("reasons") or [],
                "disposition": disposition(report),
            }
        )

    for name, description in ARRIVAL_CASES:
        report = verifier_report(
            REVIEW / "receipts" / f"{name}.json",
            REVIEW / "keys" / "ISSUER.pub",
            ["--signer-key-id", _key_id(REVIEW / "keys" / "ISSUER.pub")],
        )
        rows.append(
            {
                "case": name,
                "verdict": report["final_verdict"],
                "reasons": report.get("reasons") or [],
                "disposition": disposition(report),
            }
        )

    if args.json:
        print(json.dumps({"rows": rows}, indent=1, sort_keys=True))
        return 0
    width = max(len(row["case"]) for row in rows)
    for row in rows:
        print(
            f"  {row['case']:{width}}  verdict {row['verdict']:12} "
            f"disposition {row['disposition']}"
        )
    return 0


def _key_id(path: pathlib.Path) -> str:
    import hashlib

    return "sha256:" + hashlib.sha256(bytes.fromhex(path.read_text().strip())).hexdigest()


if __name__ == "__main__":
    raise SystemExit(main())
