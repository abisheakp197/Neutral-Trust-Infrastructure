"""A receiver turning evidence verdicts into its own reliance dispositions.

The verifier answers a question about bytes: `PASS`, `FAIL` or `INCONCLUSIVE`.
Whether a gate admits, holds or refuses is the receiver's policy, and this file
is one such policy written out. It is deliberately stricter than the verdict:

* a `PASS` from a party the receiver accepts is `ACCEPT_EVIDENCE_ONLY` -- the
  bytes are that party's, and permission is a separate claim the receipt may not
  have made;
* a `PASS` from a party the receiver does not accept is `HOLD`, because intact
  bytes with an unknown author are not an admission;
* `INCONCLUSIVE` is `HOLD` and `FAIL` is `REFUSE`.

With `--trust-store`, the receiver stops pinning one key and reads its own
`nti.trust.issuers/1` store: the key a receipt names is looked up, its validity
window is checked against the receipt's `issued_at`, and a key that is unknown
or was revoked before the receipt was dated refuses even a valid signature. That
is a receiver reason, recorded under `trust` and `reliance`, not an evidence
verdict.

Every `HOLD` is bounded: it names an owner, a condition and a deadline, and a
hold that is missing any of them is `NOT_EVALUABLE`, while a hold past its
deadline is `REFUSE`. Nothing here ages into `ACCEPT_EVIDENCE_ONLY`; acceptance
needs a new decision over current evidence and policy. `--decided-at` is
required, so the deadline is resolved against a recorded instant rather than the
machine's clock. With `--sign-key`, the record is attested with the receiver's
ML-DSA-87 key, so a third party can check who decided what without trusting this
process's database.

The logic lives in `nti_conformance.reliance`, so the evidence service and this
gate share one implementation and one `nti.receiver.policy/1` schema. Nothing
here re-derives a verdict. Run from the repository root:

    .venv/bin/python interop/uibc-eight/receiver.py --decided-at 2026-12-27T00:00:00Z
"""

from __future__ import annotations

import argparse
import json
import pathlib
import subprocess
import sys
import tempfile
from datetime import datetime, timezone

from nti_conformance import reliance

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[1]
REVIEW = HERE.parent / "review-2026-12"

ACCEPT = reliance.ACCEPT
HOLD = reliance.HOLD
REFUSE = reliance.REFUSE

# The receiver's keyring when no trust store is given: one key, the party it is
# willing to hear from. The pin is not read from the evidence. A case that pins
# nothing is a case where this receiver was given no identity to check, which is
# why it holds rather than admits.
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
                "args": ["--signer-key-id", reliance.key_id(_public_key_bytes(key))],
            }
        )
    return rows


def _public_key_bytes(path: pathlib.Path) -> bytes:
    return bytes.fromhex(path.read_text().strip())


def _when(value: str | None, label: str) -> datetime:
    parsed = reliance.parse_instant(value)
    if parsed is None:
        raise SystemExit(f"error: --{label} {value!r} is not an RFC 3339 instant with an offset")
    return parsed


def _trust_module():
    """The service's issuer trust store, reused rather than reimplemented."""
    sys.path.insert(0, str(ROOT / "packages" / "nti-three-domain"))
    try:
        from nti_domain import trust
    except ImportError as exc:  # pragma: no cover - a source tree has the package
        raise SystemExit(
            "--trust-store needs the nti-three-domain package, which ships in this repository"
        ) from exc
    return trust


def trust_block(trust, store: dict, receipt: dict) -> dict:
    """Resolve the receipt's key, then its issuer's authority, separately.

    The instant is `issued_at`, not the evaluation instant: the question is
    whether the key was valid *when it signed*, which is a property of the
    receipt, not of the policy reading it later. The trust answer keeps key
    recognition (`accepted`) apart from issuer authority (`issuer_authorized`);
    a valid key does not imply that the issuer may speak for this actor and
    capability.
    """
    key = receipt.get("signing_key_id") or (receipt.get("signature") or {}).get("key_id")
    issued = receipt.get("issued_at")
    base = {
        "key_id": key,
        "checked_at": issued,
        "store_policy_id": store.get("policy_id"),
        "store_digest": reliance.digest(store),
        "issuer_authorized": None,
        "authority_reason": None,
        "authority_detail": None,
    }
    if not key:
        return {
            **base,
            "accepted": None,
            "reason": "no_signing_key_presented",
            "detail": "the receipt names no signing key, so the trust store has nothing to resolve",
        }
    matches = [record for record in trust.records(store) if record.key_id == key]
    if not matches:
        return {
            **base,
            "accepted": False,
            "reason": trust.UNKNOWN_KEY,
            "detail": f"{key} is not in the receiver's accepted issuers",
        }
    if len(matches) > 1:
        return {
            **base,
            "accepted": False,
            "reason": "key_registered_to_multiple_issuers",
            "detail": f"{key} belongs to more than one accepted issuer, so the receiver cannot name one",
        }
    record = matches[0]
    resolution = trust.resolve(store, record.issuer_id, key, issued)
    action = receipt.get("action") if isinstance(receipt.get("action"), dict) else {}
    if resolution.ok:
        authority = trust.authority(
            store,
            resolution.issuer_id,
            action.get("actor"),
            action.get("capability_id"),
        )
        issuer_authorized = authority.authorized
        authority_reason = authority.reason
        authority_detail = authority.detail
    else:
        # The key question already failed, so an authority answer would be
        # about an issuer the receiver has not accepted for this receipt.
        issuer_authorized = None
        authority_reason = "issuer_authority_not_checked"
        authority_detail = "the signing key was not accepted, so issuer authority was not consulted"
    return {
        **base,
        "accepted": resolution.ok,
        "reason": resolution.reason,
        "issuer_id": resolution.issuer_id,
        "detail": resolution.detail,
        "public_key": record.public_key.hex() if resolution.ok else None,
        "issuer_authorized": issuer_authorized,
        "authority_reason": authority_reason,
        "authority_detail": authority_detail,
    }


def _materialise(hex_key: str, directory: str) -> pathlib.Path:
    """Write the accepted key where the verifier subprocess can read it."""
    name = reliance.key_id(bytes.fromhex(hex_key)).replace(":", "_") + ".pub"
    path = pathlib.Path(directory) / name
    path.write_text(hex_key + "\n", encoding="utf-8")
    return path


def _without_pin(argv: list[str]) -> list[str]:
    out: list[str] = []
    skip = False
    for item in argv:
        if skip:
            skip = False
            continue
        if item == "--signer-key-id":
            skip = True
            continue
        out.append(item)
    return out


def _verifier_args(
    row: dict,
    gate: dict,
    args: argparse.Namespace,
    trust: dict | None,
    explicit_instant: str | None,
) -> list[str]:
    if trust is None:
        extra = ["--signer-key-id", args.pin] if args.pin else list(row["args"])
    else:
        # A trust store replaces per-case pinning, but not the rest of the case
        # configuration: `--require-status-evidence` and friends still apply.
        # The key it accepted is the only pin; a key it refused is not pinned,
        # so the evidence still says what the bytes are worth without the
        # receiver pretending to accept it.
        extra = _without_pin(row["args"])
        if trust.get("accepted") is True:
            extra += ["--signer-key-id", trust["key_id"]]
    evaluation = (gate.get("evaluation") or {}).get("policy", "authority-at-signing")
    if "--policy" not in extra:
        extra += ["--policy", evaluation]
    if explicit_instant is not None and "--evaluate-at" not in extra:
        extra += ["--evaluate-at", explicit_instant]
    return extra


def build(args: argparse.Namespace) -> list[dict]:
    try:
        gate = reliance.policy_document(
            json.loads(pathlib.Path(args.policy).read_text(encoding="utf-8")) if args.policy else None
        )
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        raise SystemExit(f"error: receiver policy: {exc}") from exc
    store = None
    trust = None
    if args.trust_store or gate.get("trust_store") is not None:
        trust = _trust_module()
        try:
            store = (
                trust.load(args.trust_store)
                if args.trust_store
                else trust.validate(gate["trust_store"])
            )
        except trust.TrustStoreError as exc:
            raise SystemExit(f"error: trust store: {exc}") from exc
    decided_at = _when(args.decided_at, "decided-at")
    observed_at = _when(args.observed_at, "observed-at") if args.observed_at else decided_at
    explicit_instant = args.evaluate_at or (gate.get("evaluation") or {}).get("evaluate_at")
    if explicit_instant is not None:
        _when(explicit_instant, "evaluate-at")

    records = []
    with tempfile.TemporaryDirectory(prefix="nti-trust-") as key_dir:
        for row in case_inputs(args):
            receipt = json.loads(row["receipt"].read_text(encoding="utf-8"))
            trust_answer = trust_block(trust, store, receipt) if trust else None
            extra = _verifier_args(row, gate, args, trust_answer, explicit_instant)
            public_key = row["public_key"]
            if trust_answer and trust_answer.get("public_key"):
                public_key = _materialise(trust_answer["public_key"], key_dir)
            report = verifier_report(row["receipt"], public_key, extra)
            record = reliance.decide(
                report,
                receipt,
                policy=gate,
                observed_at=observed_at,
                decided_at=decided_at,
                case=row["case"],
                explicit_instant=explicit_instant,
                trust=trust_answer,
                supersedes=args.supersedes,
                inputs={
                    "receipt": _relative(row["receipt"]),
                    "public_key": (
                        _relative(public_key) if public_key == row["public_key"] else "trust-store"
                    ),
                    "verifier_args": extra,
                },
            )
            if args.sign_key:
                try:
                    record = reliance.sign_record(record, args.sign_key)
                except (OSError, ValueError) as exc:
                    raise SystemExit(f"error: decision attestation: {exc}") from exc
            records.append(record)
    return records


def _relative(path: pathlib.Path) -> str:
    try:
        return path.relative_to(ROOT).as_posix()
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
        if record.get("reliance"):
            line += f"  (receiver: {record['reliance']['reason']})"
        hold = record.get("hold")
        if hold:
            if hold["state"] == reliance.INVALID:
                line += "  (NOT_EVALUABLE: " + "; ".join(hold["problems"]) + ")"
            elif hold["state"] == reliance.EXPIRED:
                line += f"  (hold expired at {hold['deadline']}; re-evaluate)"
            else:
                line += f"  (owner {hold['owner']}, due {hold['deadline']})"
        if record.get("attestation"):
            line += "  [attested]"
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
            "a nti.receiver.policy/1 file: the evaluation policy and the hold owner, "
            "condition and deadline. Omit to use the reference policy"
        ),
    )
    parser.add_argument(
        "--trust-store",
        default=None,
        help=(
            "a nti.trust.issuers/1 file: the issuers and keys this receiver accepts. "
            "Overrides a trust_store embedded in --policy"
        ),
    )
    parser.add_argument(
        "--sign-key",
        default=None,
        help="an ML-DSA-87 secret key (hex, mode 0600) that attests each decision record",
    )
    parser.add_argument("--case", default=None, help="run one case by name")
    parser.add_argument(
        "--observed-at",
        default=None,
        help="when this receiver read the evidence (RFC 3339); defaults to --decided-at",
    )
    parser.add_argument(
        "--decided-at",
        required=True,
        help="when this receiver recorded its decision (RFC 3339); bounds any hold deadline",
    )
    parser.add_argument(
        "--evaluate-at",
        default=None,
        help="an explicit instant for the policy to read, passed through to the verifier",
    )
    parser.add_argument(
        "--supersedes",
        default=None,
        help="the record_digest of an earlier decision this run replaces",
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


if __name__ == "__main__":
    raise SystemExit(main())
