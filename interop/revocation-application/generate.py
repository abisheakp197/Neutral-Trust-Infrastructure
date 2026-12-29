"""The ordering cases: who applied a revocation, and when.

The receipt, the authority-state statement, the keyring, the policy and the
admission document are copied unchanged from
`interop/authorization-v7-vectors/08-revoked-before-instant`. That case records a
withdrawal at 09:30 and reads the grant at the execution instant 09:59:30.

What this package adds is the one fact that case never carried: a record signed
by the receiver itself saying when it applied that withdrawal. Three answers
follow, and they are not interchangeable:

  applied-before   the receiver had applied the withdrawal by 09:59:30: the
                   decision it took was taken on a state it knew was withdrawn
  applied-after    the receiver applied it at 10:30, after the instant: the
                   answer given for 09:59:30 stands, and the authority's earlier
                   claim does not retract it
  no-record        nothing orders the withdrawal against the receiver's own
                   state: the question is open, and open is reported as open

The rest of the matrix is about records that cannot carry the weight. Each one
is a separate way to lose the ordering evidence while keeping a plausible file:
edited after signing, unsigned, signed by another verifier, bound to another
withdrawal, disagreeing with a second record, or carrying a clock uncertainty
that spans the instant.

    .venv/bin/python interop/revocation-application/generate.py

The verifier key is minted per run and its public half is written to
`keys/VERIFIER.pub`. The secret half is never written into the repository: it is
kept in a private temporary file for the length of the run, which is why the
records below can be regenerated but the signatures in them change each time.
"""

from __future__ import annotations

import hashlib
import json
import os
import pathlib
import shutil
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / "packages" / "nti-conformance" / "src"))

from dilithium_py.ml_dsa import ML_DSA_87  # noqa: E402

from nti_conformance import revocation_applied  # noqa: E402

VERIFIER_ID = "org:example:receiver"
OTHER_VERIFIER_ID = "org:other:receiver"
SOURCE = "registry:example:authority"
APPLIED_AT = "2027-05-01T09:45:00Z"
LATER = "2027-05-01T10:30:00Z"


def read(name: str) -> dict:
    return json.loads((HERE / "base" / name).read_text(encoding="utf-8"))


def write(name: str, document: dict) -> None:
    (HERE / name).write_text(json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def write_manifest() -> None:
    lines = []
    for path in sorted(HERE.rglob("*")):
        if not path.is_file() or path == HERE / "MANIFEST.sha256":
            continue
        if "__pycache__" in path.parts:
            continue
        lines.append(f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.relative_to(HERE).as_posix()}")
    (HERE / "MANIFEST.sha256").write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> int:
    (HERE / "keys").mkdir(exist_ok=True)
    state = read("authority-state.json")
    status_record = state
    revocation = {
        "status_source": state["authorizer_id"],
        "revoked_at": state["revoked_at"],
        "reason_code": "revoked",
        "authorization_id": state.get("authorization_id"),
    }

    public_key, secret_key = ML_DSA_87.keygen()
    other_public, other_secret = ML_DSA_87.keygen()
    (HERE / "keys" / "VERIFIER.pub").write_text(public_key.hex() + "\n", encoding="utf-8")
    (HERE / "keys" / "OTHER.pub").write_text(other_public.hex() + "\n", encoding="utf-8")

    def record(
        applied_at: str = APPLIED_AT,
        *,
        verifier_id: str = VERIFIER_ID,
        key=secret_key,
        key_public=public_key,
        status: dict = status_record,
        revoked_at: str | None = None,
        uncertainty: int = 0,
        clock: str = "verifier-clock",
        sign: bool = True,
    ) -> dict:
        document = revocation_applied.build(
            verifier_id,
            applied_at,
            status_source=SOURCE,
            status_record=status,
            revoked_at=revoked_at,
            reason_code="revoked",
            clock_source=clock,
            uncertainty_seconds=uncertainty,
        )
        return revocation_applied.sign(document, key, key_public) if sign else document

    before = record()
    after = record(LATER)
    at_instant = record("2027-05-01T09:59:30Z")
    spanning = record("2027-05-01T09:59:20Z", uncertainty=30)
    unsigned = record(sign=False)
    tampered = record()
    tampered["applied_at"] = "2027-05-01T09:00:00Z"
    other_verifier = record(verifier_id=OTHER_VERIFIER_ID, key=other_secret, key_public=other_public)
    # Signed by this receiver's key but about a withdrawal the receiver is not
    # holding: the digest and the time are both moved.
    elsewhere = record()
    elsewhere["revocation"]["status_record_digest"] = "sha256:" + "00" * 32
    elsewhere["revocation"]["revoked_at"] = "2027-05-01T08:00:00Z"
    elsewhere = revocation_applied.sign(
        {name: value for name, value in elsewhere.items() if name != "signature"}, secret_key, public_key
    )
    conflicting_a = record()
    conflicting_b = record(LATER)

    for name, document in {
        "applied-before.json": before,
        "applied-after.json": after,
        "applied-at-instant.json": at_instant,
        "uncertainty-spans.json": spanning,
        "unsigned.json": unsigned,
        "tampered.json": tampered,
        "wrong-verifier.json": other_verifier,
        "other-revocation.json": elsewhere,
        "conflicting-a.json": conflicting_a,
        "conflicting-b.json": conflicting_b,
    }.items():
        write(name, document)

    base_args = [
        "--signer-key-id",
        read("receipt.json")["signature"]["key_id"],
        "--keyring",
        "base/keyring.json",
        "--policy-file",
        "base/policy.json",
        "--admission",
        "base/admission.json",
        "--authority-state",
        "base/authority-state.json",
        "--revocation-application-key",
        "keys/VERIFIER.pub",
        "--revocation-verifier-id",
        VERIFIER_ID,
    ]

    def case(record_paths: list[str], *, verdict: str, exit_code: int, dimensions: dict, why: str, extra=None) -> dict:
        args = list(base_args)
        for path in record_paths:
            args += ["--revocation-application", path]
        args += list(extra or [])
        return {
            "receipt": "base/receipt.json",
            "key": "base/receipt.pub",
            "args": args,
            "verdict": verdict,
            "exit": exit_code,
            "dimensions": dimensions,
            "why": why,
        }

    cases = {
        "_comment": [
            "Read with `verify_cases.py`. Paths are relative to interop/revocation-application/.",
            "`dimensions` pins the answer for the two questions this package is about:",
            "`revocation_status` (the authority's record, read against the receiver's own",
            "state) and `evaluation_time_validity` (the same question at the instant the",
            "policy names).",
        ],
        "applied-before": case(
            ["applied-before.json"],
            verdict="FAIL",
            exit_code=1,
            dimensions={"revocation_status": "contradicted", "evaluation_time_validity": "contradicted"},
            why="the receiver recorded the withdrawal as applied at 09:45, before the instant it answered "
            "for: the decision was taken on a state the receiver knew was withdrawn",
        ),
        "applied-after": case(
            ["applied-after.json"],
            verdict="PASS",
            exit_code=0,
            dimensions={"revocation_status": "established", "evaluation_time_validity": "established"},
            why="the authority claims the withdrawal at 09:30 and the receiver applied it at 10:30, after "
            "the instant: the answer given for 09:59:30 stands, and a later claim does not retract it",
        ),
        "no-record": case(
            [],
            verdict="INCONCLUSIVE",
            exit_code=2,
            dimensions={"revocation_status": "not_established", "evaluation_time_validity": "not_established"},
            why="a withdrawal is recorded and nothing orders it against the receiver's own state: the "
            "question is open, and open is neither a pass nor a failure",
        ),
        "applied-at-instant": case(
            ["applied-at-instant.json"],
            verdict="FAIL",
            exit_code=1,
            dimensions={"revocation_status": "contradicted", "evaluation_time_validity": "contradicted"},
            why="applied at the instant itself, which is at or before it: the boundary belongs to the "
            "withdrawal, not to the decision",
        ),
        "uncertainty-spans": case(
            ["uncertainty-spans.json"],
            verdict="INCONCLUSIVE",
            exit_code=2,
            dimensions={"revocation_status": "not_established", "evaluation_time_validity": "not_established"},
            why="applied at 09:59:20 with a stated uncertainty of 30s: the window covers the instant, so "
            "the order is not established and is not guessed",
        ),
        "unsigned": case(
            ["unsigned.json"],
            verdict="INCONCLUSIVE",
            exit_code=2,
            dimensions={"revocation_status": "not_established", "evaluation_time_validity": "not_established"},
            why="an unsigned timestamp is not evidence: the record cannot order anything",
        ),
        "tampered": case(
            ["tampered.json"],
            verdict="INCONCLUSIVE",
            exit_code=2,
            dimensions={"revocation_status": "not_established", "evaluation_time_validity": "not_established"},
            why="the application time was edited after signing, so the signature does not verify and the "
            "record cannot be read",
        ),
        "wrong-verifier": case(
            ["wrong-verifier.json"],
            verdict="INCONCLUSIVE",
            exit_code=2,
            dimensions={"revocation_status": "not_established", "evaluation_time_validity": "not_established"},
            why="the record was applied by another receiver; its clock is not this receiver's state",
        ),
        "other-revocation": case(
            ["other-revocation.json"],
            verdict="INCONCLUSIVE",
            exit_code=2,
            dimensions={"revocation_status": "not_established", "evaluation_time_validity": "not_established"},
            why="the record names a withdrawal the receiver is not holding: applying one withdrawal says "
            "nothing about another",
        ),
        "conflicting": case(
            ["conflicting-a.json", "conflicting-b.json"],
            verdict="INCONCLUSIVE",
            exit_code=2,
            dimensions={"revocation_status": "not_established", "evaluation_time_validity": "not_established"},
            why="two authentic records name different application times: the verifier does not pick one",
        ),
        "applied-before-required": case(
            ["applied-before.json"],
            verdict="FAIL",
            exit_code=1,
            dimensions={"revocation_status": "contradicted", "evaluation_time_validity": "contradicted"},
            why="the same evidence under a receiver that requires established authorization: the "
            "contradiction stands and the exit code says so",
            extra=["--require-authorized-execution"],
        ),
    }
    write("cases.json", cases)
    write_manifest()
    print(f"wrote {len(cases) - 1} cases")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
