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

Every `HOLD` is bounded: it names an owner, a condition and a deadline, and a
hold that is missing any of them is `NOT_EVALUABLE`, while a hold past its
deadline is `REFUSE`. Nothing here ages into `ACCEPT_EVIDENCE_ONLY`; acceptance
needs a new decision over current evidence and policy. The decision record also
names the evaluation instant the receiver's policy selected and the member it
came from. See `receiver_policy.py` for the rule and `README.md` for the record.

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
from datetime import datetime, timezone

HERE = pathlib.Path(__file__).resolve().parent
REVIEW = HERE.parent / "review-2026-12"
sys.path.insert(0, str(HERE))

import receiver_policy  # noqa: E402

ACCEPT = receiver_policy.ACCEPT
HOLD = receiver_policy.HOLD
REFUSE = receiver_policy.REFUSE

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


def load_cases() -> dict:
    return {
        name: case
        for name, case in json.loads((HERE / "cases.json").read_text(encoding="utf-8")).items()
        if not name.startswith("_")
    }


def case_inputs(args: argparse.Namespace) -> list[dict]:
    """Every case this receiver is willing to read, with its own trust inputs."""
    cases = load_cases()
    arrival = {name for name, _ in ARRIVAL_CASES}
    if args.case is not None and args.case not in cases and args.case not in arrival:
        raise SystemExit(f"error: unknown case {args.case!r}")

    rows = []
    for name, case in cases.items():
        if args.case is not None and name != args.case:
            continue
        rows.append(
            {
                "case": name,
                "receipt": HERE / case["receipt"],
                "public_key": KEYRING,
                "args": list(case.get("args") or []),
            }
        )
    for name in sorted(arrival):
        if args.case is not None and name != args.case:
            continue
        key = REVIEW / "keys" / "ISSUER.pub"
        rows.append(
            {
                "case": name,
                "receipt": REVIEW / "receipts" / f"{name}.json",
                "public_key": key,
                "args": ["--signer-key-id", _key_id(key)],
            }
        )
    return rows


def _when(value: str | None, label: str) -> datetime:
    if value is None:
        return datetime.now(timezone.utc).replace(microsecond=0)
    parsed = receiver_policy.parse_instant(value)
    if parsed is None:
        raise SystemExit(f"error: --{label} {value!r} is not an RFC 3339 instant with an offset")
    return parsed


def _verifier_args(row: dict, gate: dict, args: argparse.Namespace) -> list[str]:
    extra = ["--signer-key-id", args.pin] if args.pin else list(row["args"])
    evaluation = (gate.get("evaluation") or {}).get("policy", "authority-at-signing")
    if "--policy" not in extra:
        extra += ["--policy", evaluation]
    if args.evaluate_at is not None and "--evaluate-at" not in extra:
        extra += ["--evaluate-at", args.evaluate_at]
    return extra


def build(args: argparse.Namespace) -> list[dict]:
    gate = receiver_policy.load_policy(
        json.loads(pathlib.Path(args.policy).read_text(encoding="utf-8")) if args.policy else None
    )
    observed_at = _when(args.observed_at, "observed-at")
    decided_at = _when(args.decided_at, "decided-at")

    records = []
    for row in case_inputs(args):
        extra = _verifier_args(row, gate, args)
        report = verifier_report(row["receipt"], row["public_key"], extra)
        receipt = json.loads(row["receipt"].read_text(encoding="utf-8"))
        records.append(
            receiver_policy.decide(
                report,
                receipt,
                policy=gate,
                observed_at=observed_at,
                decided_at=decided_at,
                case=row["case"],
                explicit_instant=args.evaluate_at,
                inputs={
                    "receipt": _relative(row["receipt"]),
                    "public_key": _relative(row["public_key"]),
                    "verifier_args": extra,
                },
            )
        )
    return records


def _relative(path: pathlib.Path) -> str:
    try:
        return path.relative_to(HERE.parents[1]).as_posix()
    except ValueError:
        return str(path)


def render(records: list[dict]) -> None:
    width = max(len(record["case"] or "") for record in records)
    for record in records:
        evidence = record["evidence"]["final_verdict"]
        line = (
            f"  {record['case']:{width}}  evidence {evidence:12} "
            f"disposition {record['disposition']}"
        )
        hold = record.get("hold")
        if hold:
            if hold["state"] == receiver_policy.INVALID:
                line += "  (NOT_EVALUABLE: " + "; ".join(hold["problems"]) + ")"
            elif hold["state"] == receiver_policy.EXPIRED:
                line += f"  (hold expired at {hold['deadline']}; re-evaluate)"
            else:
                line += f"  (owner {hold['owner']}, due {hold['deadline']})"
        print(line)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    parser.add_argument(
        "--pin",
        default=None,
        help="a key id this receiver expects in every case, overriding the per-case configuration",
    )
    parser.add_argument(
        "--policy",
        default=None,
        help=(
            "a nti.receiver.gate-policy/1 file: the evaluation policy and the hold "
            "owner, condition and deadline. Omit to use the reference policy"
        ),
    )
    parser.add_argument("--case", default=None, help="run one case by name")
    parser.add_argument(
        "--observed-at",
        default=None,
        help="when this receiver read the evidence (RFC 3339); recorded, not used as the instant",
    )
    parser.add_argument(
        "--decided-at",
        default=None,
        help="when this receiver recorded its decision (RFC 3339); bounds any hold deadline",
    )
    parser.add_argument(
        "--evaluate-at",
        default=None,
        help="an explicit instant for the policy to read, passed through to the verifier",
    )
    parser.add_argument(
        "--record",
        default=None,
        help="write the decision records to this path, so the decision can be reproduced",
    )
    args = parser.parse_args(argv)

    records = build(args)
    document = {"rows": records}
    if args.record:
        pathlib.Path(args.record).write_text(
            json.dumps(document, indent=1, sort_keys=True) + "\n", encoding="utf-8"
        )
    if args.json:
        print(json.dumps(document, indent=1, sort_keys=True))
    else:
        render(records)
    return 0


def _key_id(path: pathlib.Path) -> str:
    import hashlib

    return "sha256:" + hashlib.sha256(bytes.fromhex(path.read_text().strip())).hexdigest()


if __name__ == "__main__":
    raise SystemExit(main())
