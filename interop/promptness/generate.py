"""Build the promptness fixtures: real receipts, real applications, real commits.

    .venv/bin/python interop/promptness/generate.py

Two withdrawals are used throughout, so a case that measures one cannot be
satisfied by evidence about the other:

    base/authority-state.json     withdrawal R1
    authority-state-other.json    withdrawal R2, same grant, different statement

Every record is signed with a key generated per run and never committed. The
fixtures keep the public key, the signed records and the commit proofs; a
regenerated set has different bytes and the same answers, so `cases.json` is
stable across runs while `MANIFEST.sha256` is not.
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

from nti_conformance import ordering, revocation_applied, revocation_promptness as promptness  # noqa: E402
from nti_conformance.canonical import canonical_bytes, key_id  # noqa: E402
from nti_conformance.verifier_log import ReplicatedLog  # noqa: E402

VERIFIER_ID = "org:example:receiver"
LOGICAL_ID = "verifier:example:authz"
LOGICAL_ID_B = "verifier:example:authz-b"
REPLICA = "replica-1"
DOMAIN = "replica-1/boot-7f3a"
DOMAIN_REPLICA_2 = "replica-2/boot-7f3a"
DOMAIN_NEXT_BOOT = "replica-1/boot-9c11"
BASE_SOURCE = ROOT / "interop" / "revocation-application" / "base"
STATE = pathlib.Path(tempfile.mkdtemp(prefix="nti-promptness-"))


def digest(document: dict) -> str:
    return "sha256:" + hashlib.sha256(canonical_bytes(document)).hexdigest()


def write(name: str, document: dict) -> None:
    (HERE / name).write_text(json.dumps(document, indent=1, sort_keys=True) + "\n", encoding="utf-8")


def load(name: str) -> dict:
    return json.loads((HERE / name).read_text(encoding="utf-8"))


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
    for item in list(HERE.glob("*.json")):
        if item.name != "cases.json":
            item.unlink()
    for name in ("base", "keys"):
        if (HERE / name).exists():
            shutil.rmtree(HERE / name)
        (HERE / name).mkdir()

    for name in (
        "receipt.json",
        "receipt.pub",
        "gate.pub",
        "policy.json",
        "admission.json",
        "authority-state.json",
        "keyring.json",
    ):
        shutil.copy2(BASE_SOURCE / name, HERE / "base" / name)

    first = load("base/authority-state.json")
    other = json.loads(json.dumps(first))
    other["revoked_at"] = "2027-05-01T09:31:00Z"
    other["issued_at"] = "2027-05-01T18:01:00Z"
    write("authority-state-other.json", other)

    public, secret = ML_DSA_87.keygen()
    key_path = STATE / "verifier.key"
    key_path.write_text(secret.hex(), encoding="utf-8")
    key_path.chmod(stat.S_IRUSR | stat.S_IWUSR)
    (HERE / "keys" / "VERIFIER.pub").write_text(public.hex(), encoding="utf-8")

    base_keyring = load("base/keyring.json")
    keyring = {"schema": base_keyring.get("schema"), "keys": list(base_keyring["keys"])}
    keyring["keys"].append({"key_id": key_id(public), "public_key": public.hex()})

    log = ReplicatedLog.initialise(STATE / "plog", LOGICAL_ID, ["replica-1", "replica-2", "replica-3"], 2)
    for replica in log.replicas.values():
        keyring["keys"].append({"key_id": replica.key_id, "public_key": replica.public_key.hex()})
    write("membership.json", log.membership_document())

    def submit(document: dict, kind: str, statement: dict) -> dict:
        return log.submit(
            kind=kind,
            event_id=document["event"]["id"],
            record_digest=digest(document),
            subject_digest=revocation_applied.statement_digest(statement),
        )

    def next_sequence() -> int:
        return (log.last_position()[1] or 0) + 1

    def receipt(name: str, at: str, statement: dict, **kwargs) -> dict:
        document = promptness.build_receipt(
            VERIFIER_ID,
            kwargs.pop("logical_id", LOGICAL_ID),
            kwargs.pop("replica", REPLICA),
            at,
            status_source="registry:example:authority",
            status_record=statement,
            event_id=f"urn:nti:event:received-{name}",
            epoch=kwargs.pop("epoch", log.epoch),
            sequence=next_sequence(),
            clock_domain_id=kwargs.pop("clock_domain_id", DOMAIN),
            **kwargs,
        )
        document = promptness.sign_receipt(document, secret, public)
        write(f"received-{name}.json", document)
        write(f"commit-received-{name}.json", submit(document, ordering.KIND_REVOCATION_RECEIVED, statement))
        return document

    def application(name: str, at: str, statement: dict, received: dict, **kwargs) -> dict:
        document = revocation_applied.build_v3(
            VERIFIER_ID,
            kwargs.pop("logical_id", LOGICAL_ID),
            at,
            status_source="registry:example:authority",
            status_record=statement,
            event_id=f"urn:nti:event:applied-{name}",
            epoch=kwargs.pop("epoch", log.epoch),
            sequence=next_sequence(),
            receipt_digest=kwargs.pop("receipt_digest", promptness.receipt_digest(received)),
            receipt_event_id=kwargs.pop("receipt_event_id", received["event"]["id"]),
            clock_domain_id=kwargs.pop("clock_domain_id", DOMAIN),
            clock_uncertainty_ms=kwargs.pop("clock_uncertainty_ms", 0),
            **kwargs,
        )
        document = revocation_applied.sign(document, secret, public)
        write(f"applied-{name}.json", document)
        write(f"commit-applied-{name}.json", submit(document, ordering.KIND_REVOCATION_APPLIED, statement))
        return document

    # ------------------------------------------------------- the ordinary pairs
    receipt("within", "2027-05-01T09:30:00.000Z", first)
    application("within", "2027-05-01T09:30:05.000Z", first, load("received-within.json"))

    receipt("exact", "2027-05-01T09:30:00.000Z", first, clock_resolution_ms=0)
    application(
        "exact",
        "2027-05-01T09:30:30.000Z",
        first,
        load("received-exact.json"),
        clock_resolution_ms=0,
    )

    receipt("uncertain", "2027-05-01T09:30:00.000Z", first, clock_uncertainty_ms=500)
    application(
        "uncertain",
        "2027-05-01T09:30:30.000Z",
        first,
        load("received-uncertain.json"),
        clock_uncertainty_ms=500,
    )

    receipt("exceeded", "2027-05-01T09:31:00.000Z", other)
    application("exceeded", "2027-05-01T09:31:45.000Z", other, load("received-exceeded.json"))

    # A receipt for the other withdrawal, paired with an application that acted
    # on the first one: both authentic, about different revocations.
    receipt("crossed", "2027-05-01T09:32:00.000Z", other)
    application("crossed", "2027-05-01T09:32:10.000Z", first, load("received-crossed.json"))

    # Two authentic receipts for one acceptance that disagree about when it was.
    receipt("duplicate-a", "2027-05-01T09:33:00.000Z", first)
    application("duplicate", "2027-05-01T09:33:20.000Z", first, load("received-duplicate-a.json"))
    duplicate_b = promptness.build_receipt(
        VERIFIER_ID,
        LOGICAL_ID,
        REPLICA,
        "2027-05-01T09:33:00.500Z",
        status_source="registry:example:authority",
        status_record=first,
        event_id="urn:nti:event:received-duplicate-b",
        epoch=log.epoch,
        sequence=next_sequence(),
        clock_domain_id=DOMAIN,
    )
    write("received-duplicate-b.json", promptness.sign_receipt(duplicate_b, secret, public))

    # The log commits the application before the receipt while the times say the
    # opposite: positions order events, and here they disagree with the clocks.
    position = next_sequence()
    out_of_order_receipt = promptness.build_receipt(
        VERIFIER_ID,
        LOGICAL_ID,
        REPLICA,
        "2027-05-01T09:51:00.000Z",
        status_source="registry:example:authority",
        status_record=first,
        event_id="urn:nti:event:received-out-of-order",
        epoch=log.epoch,
        sequence=position + 1,
        clock_domain_id=DOMAIN,
    )
    out_of_order_receipt = promptness.sign_receipt(out_of_order_receipt, secret, public)
    write("received-out-of-order.json", out_of_order_receipt)
    out_of_order_applied = revocation_applied.build_v3(
        VERIFIER_ID,
        LOGICAL_ID,
        "2027-05-01T09:51:30.000Z",
        status_source="registry:example:authority",
        status_record=first,
        event_id="urn:nti:event:applied-out-of-order",
        epoch=log.epoch,
        sequence=position,
        receipt_digest=promptness.receipt_digest(out_of_order_receipt),
        receipt_event_id=out_of_order_receipt["event"]["id"],
        clock_domain_id=DOMAIN,
    )
    out_of_order_applied = revocation_applied.sign(out_of_order_applied, secret, public)
    write("applied-out-of-order.json", out_of_order_applied)
    write(
        "commit-applied-out-of-order.json",
        submit(out_of_order_applied, ordering.KIND_REVOCATION_APPLIED, first),
    )
    write(
        "commit-received-out-of-order.json",
        submit(out_of_order_receipt, ordering.KIND_REVOCATION_RECEIVED, first),
    )

    # A pair split across an epoch boundary.
    receipt("cross-epoch", "2027-05-01T10:00:00.000Z", first)
    write("checkpoint-epoch-1.json", log.checkpoint())
    log.advance_epoch(2)
    application("cross-epoch", "2027-05-01T10:00:04.000Z", first, load("received-cross-epoch.json"))

    # Receipt and application on two replicas: one wall clock, two clocks.
    receipt("failover", "2027-05-01T10:10:00.000Z", first)
    application(
        "failover",
        "2027-05-01T10:10:06.000Z",
        first,
        load("received-failover.json"),
        clock_domain_id=DOMAIN_REPLICA_2,
    )

    # Receipt before a reboot, application after it.
    receipt("restart", "2027-05-01T10:20:00.000Z", first)
    application(
        "restart",
        "2027-05-01T10:20:09.000Z",
        first,
        load("received-restart.json"),
        clock_domain_id=DOMAIN_NEXT_BOOT,
    )

    # A receipt whose verifier is not the one this receiver holds a key for.
    other_verifier = promptness.build_receipt(
        "org:example:other",
        LOGICAL_ID,
        REPLICA,
        "2027-05-01T10:30:00.000Z",
        status_source="registry:example:authority",
        status_record=first,
        event_id="urn:nti:event:received-other-verifier",
        epoch=log.epoch,
        sequence=next_sequence(),
        clock_domain_id=DOMAIN,
    )
    write("received-other-verifier.json", promptness.sign_receipt(other_verifier, secret, public))

    # A receipt for the other withdrawal, offered against the first statement.
    receipt("other-withdrawal", "2027-05-01T10:40:00.000Z", other)

    # A receipt from a second logical verifier, paired with an application from
    # the first: two logs, and no duration between them.
    receipt("other-log", "2027-05-01T10:50:00.000Z", first, logical_id=LOGICAL_ID_B)
    application("other-log", "2027-05-01T10:50:03.000Z", first, load("received-other-log.json"))

    # An application that cites a receipt nobody supplied.
    application(
        "substituted",
        "2027-05-01T11:00:05.000Z",
        first,
        {"event": {"id": "urn:nti:event:received-nowhere"}},
        receipt_digest="sha256:" + "0" * 64,
    )

    # A /2 application: authentic, ordered, and unable to name a receipt or clock.
    receipt("legacy", "2027-05-01T11:09:55.000Z", first)
    legacy = revocation_applied.build_v2(
        VERIFIER_ID,
        LOGICAL_ID,
        "2027-05-01T11:10:00.000Z",
        status_source="registry:example:authority",
        status_record=first,
        event_id="urn:nti:event:applied-legacy",
        epoch=log.epoch,
        sequence=next_sequence(),
    )
    legacy = revocation_applied.sign(legacy, secret, public)
    write("applied-legacy.json", legacy)
    write("commit-applied-legacy.json", submit(legacy, ordering.KIND_REVOCATION_APPLIED, first))

    # ------------------------------------------------------------- mutations
    tampered_receipt = json.loads(json.dumps(load("received-within.json")))
    tampered_receipt["received_at"] = "2027-05-01T09:00:00.000Z"
    write("received-signature-tampered.json", tampered_receipt)

    tampered_application = json.loads(json.dumps(load("applied-within.json")))
    tampered_application["applied_at"] = "2027-05-01T11:00:00.000Z"
    write("applied-signature-tampered.json", tampered_application)

    short = json.loads(json.dumps(load("commit-applied-within.json")))
    short["acks"] = short["acks"][:1]
    write("commit-applied-quorum-short.json", short)

    write("commit-applied-swapped.json", load("commit-received-within.json"))

    write(
        "keyring.json",
        {"schema": keyring["schema"], "keys": sorted(keyring["keys"], key=lambda item: item["key_id"])},
    )
    write("profile-30s.json", promptness.profile_document(30))
    write("profile-1s.json", promptness.profile_document(1, name="nti.revocation.promptness/tight"))
    write("profile-none.json", promptness.profile_document(None, name="nti.revocation.promptness/unbounded"))
    write_manifest()
    print(f"wrote fixtures to {HERE}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
