"""Build the shared handover scenario: one verifier, one history, four questions.

    .venv/bin/python interop/moltrust/generate.py

The scenario is the NTI half of the proposed interoperability test with MolTrust.
It tells one story a reviewer can follow without reading the specification:

    pos 1  revocation.applied       09:45   the withdrawal was applied
    pos 2  authorization.decision   09:59   the question was answered
    pos 3  revocation.applied       10:30   a second withdrawal, later
    pos 4  revocation.applied       --      a record naming a statement we do not hold

The decision commit at position 2 is the same event in every question, because a
verifier has one history. What changes between questions is which of the
verifier's own records the receiver is shown, and that is the whole point: the
receiver is not asked to believe a story about the verifier, it is given the
verifier's signed records and a quorum proof of where they sit.

Key material is minted per run and never committed; the package keeps the public
keys, the signed records and the commits. A regenerated set has different bytes
and the same expected answers, so `cases.json` is stable across runs while
`MANIFEST.sha256` is not. That trade-off is inherited from
`interop/verifier-ordering/` and is stated in the README rather than hidden.
"""

from __future__ import annotations

import hashlib
import json
import pathlib
import shutil
import stat
import sys
import tempfile

from dilithium_py.ml_dsa import ML_DSA_87

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / "packages" / "nti-conformance" / "src"))

from nti_conformance import ordering, revocation_applied  # noqa: E402
from nti_conformance.canonical import canonical_bytes, key_id  # noqa: E402
from nti_conformance.verifier_log import ReplicatedLog  # noqa: E402

VERIFIER_ID = "org:example:receiver"
LOGICAL_ID = "verifier:example:authz"
BASE_SOURCE = ROOT / "interop" / "revocation-application" / "base"
SCENARIO = HERE / "scenario"
STATE = pathlib.Path(tempfile.mkdtemp(prefix="nti-moltrust-"))

BASE_FILES = (
    "receipt.json",
    "receipt.pub",
    "gate.pub",
    "policy.json",
    "admission.json",
    "authority-state.json",
    "keyring.json",
)


def digest(document: dict) -> str:
    return "sha256:" + hashlib.sha256(canonical_bytes(document)).hexdigest()


def write(name: str, document: dict) -> None:
    path = SCENARIO / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(document, indent=1, sort_keys=True) + "\n", encoding="utf-8")


def write_text(name: str, text: str) -> None:
    path = SCENARIO / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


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
    try:
        return build()
    finally:
        shutil.rmtree(STATE, ignore_errors=True)


def build() -> int:
    if SCENARIO.exists():
        shutil.rmtree(SCENARIO)
    SCENARIO.mkdir()
    for name in BASE_FILES:
        shutil.copy2(BASE_SOURCE / name, SCENARIO / name)
    status = json.loads((SCENARIO / "authority-state.json").read_text(encoding="utf-8"))
    receipt = json.loads((SCENARIO / "receipt.json").read_text(encoding="utf-8"))

    public, secret = ML_DSA_87.keygen()
    key_path = STATE / "verifier.key"
    key_path.write_text(secret.hex(), encoding="utf-8")
    key_path.chmod(stat.S_IRUSR | stat.S_IWUSR)
    write_text("keys/VERIFIER.pub", public.hex())

    keyring = json.loads((SCENARIO / "keyring.json").read_text(encoding="utf-8"))
    keyring = {"schema": keyring.get("schema"), "keys": list(keyring["keys"])}
    keyring["keys"].append({"key_id": key_id(public), "public_key": public.hex()})

    log = ReplicatedLog.initialise(STATE / "vlog", LOGICAL_ID, ["replica-1", "replica-2", "replica-3"], 2)
    for replica in log.replicas.values():
        keyring["keys"].append({"key_id": replica.key_id, "public_key": replica.public_key.hex()})
    write("membership.json", log.membership_document())
    write("keyring.json", keyring)

    subject = revocation_applied.statement_digest(status)

    def application(applied_at: str, event_id: str, sequence: int, status_record: dict) -> dict:
        document = revocation_applied.build_v2(
            VERIFIER_ID,
            LOGICAL_ID,
            applied_at,
            status_source="registry:example:authority",
            status_record=status_record,
            event_id=event_id,
            epoch=1,
            sequence=sequence,
        )
        return revocation_applied.sign_file(document, key_path)

    # pos 1 — the withdrawal this verifier applied before it answered.
    before = application("2027-05-01T09:45:00Z", "urn:nti:event:applied-before", 1, status)
    write("applied-before.json", before)
    write(
        "commit-applied-before.json",
        log.submit(
            kind=ordering.KIND_REVOCATION_APPLIED,
            event_id=before["event"]["id"],
            record_digest=digest(before),
            subject_digest=subject,
        ),
    )

    # pos 2 — the answer. One decision, one position, shared by every question.
    write(
        "commit-decision.json",
        log.submit(
            kind=ordering.KIND_AUTHORIZATION_DECISION,
            event_id="urn:nti:event:decision",
            record_digest=digest(receipt),
            subject_digest=subject,
        ),
    )

    # pos 3 — a withdrawal applied after the answer was given.
    after = application("2027-05-01T10:30:00Z", "urn:nti:event:applied-after", 3, status)
    write("applied-after.json", after)
    write(
        "commit-applied-after.json",
        log.submit(
            kind=ordering.KIND_REVOCATION_APPLIED,
            event_id=after["event"]["id"],
            record_digest=digest(after),
            subject_digest=subject,
        ),
    )

    # pos 4 — an authentic, committed record that names a statement the receiver
    # does not hold: the analogue of a status report with no recorded lookup.
    elsewhere = dict(status, next_update="2027-05-01T20:00:00Z")
    unbound = application("2027-05-01T10:45:00Z", "urn:nti:event:applied-unbound", 4, elsewhere)
    write("applied-unbound.json", unbound)
    write(
        "commit-applied-unbound.json",
        log.submit(
            kind=ordering.KIND_REVOCATION_APPLIED,
            event_id=unbound["event"]["id"],
            record_digest=digest(unbound),
            subject_digest=revocation_applied.statement_digest(elsewhere),
        ),
    )

    write("checkpoint.json", log.checkpoint())

    write(
        "scenario.json",
        {
            "schema": "nti.moltrust.scenario/1",
            "note": (
                "One logical verifier, one history, four questions. The decision at position 2 is the "
                "same committed event in every question; only the verifier's own records shown to the "
                "receiver change. Every value below is derived from the fixtures in this directory."
            ),
            "grant": {
                "receipt": "receipt.json",
                "receipt_schema": receipt.get("schema"),
                "actor": (receipt.get("action") or {}).get("actor"),
                "capability": (receipt.get("action") or {}).get("capability_id"),
                "authority": (receipt.get("authority") or {}).get("authorizer_id"),
                "authorized_at": (receipt.get("authority") or {}).get("authorized_at"),
                "expires_at": (receipt.get("authority") or {}).get("expires_at"),
                "decision": receipt.get("decision"),
                "instant": (receipt.get("observed_status") or {}).get("recorded_at"),
                "instant_source": "observed_status.recorded_at",
                "receipt_digest": digest(receipt),
            },
            "revocation": {
                "statement": "authority-state.json",
                "statement_schema": status.get("schema"),
                "authorizer_id": status.get("authorizer_id"),
                "revoked_at": status.get("revoked_at"),
                "issued_at": status.get("issued_at"),
                "statement_digest": subject,
                "note": (
                    "revoked_at is the authority's own claim about when its decision ended. Nothing in "
                    "this package orders events by it; it is recorded so a reader can see that it is not "
                    "used."
                ),
            },
            "history": {
                "logical_verifier_id": LOGICAL_ID,
                "membership": "membership.json",
                "checkpoint": "checkpoint.json",
                "positions": [
                    {"position": 1, "kind": ordering.KIND_REVOCATION_APPLIED, "record": "applied-before.json",
                     "commit": "commit-applied-before.json", "applied_at": "2027-05-01T09:45:00Z"},
                    {"position": 2, "kind": ordering.KIND_AUTHORIZATION_DECISION, "record": "receipt.json",
                     "commit": "commit-decision.json", "instant": "2027-05-01T09:59:30Z"},
                    {"position": 3, "kind": ordering.KIND_REVOCATION_APPLIED, "record": "applied-after.json",
                     "commit": "commit-applied-after.json", "applied_at": "2027-05-01T10:30:00Z"},
                    {"position": 4, "kind": ordering.KIND_REVOCATION_APPLIED, "record": "applied-unbound.json",
                     "commit": "commit-applied-unbound.json", "applied_at": "2027-05-01T10:45:00Z",
                     "bound_to_revocation_in_hand": False},
                ],
            },
            "unbound_statement": {
                "record": "applied-unbound.json",
                "differs_from_authority_state_in": ["next_update"],
                "digest_named": (unbound.get("revocation") or {}).get("status_record_digest"),
                "digest_in_hand": subject,
            },
        },
    )

    write_manifest()
    print("scenario written; manifest lines:", len((HERE / "MANIFEST.sha256").read_text().splitlines()))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
