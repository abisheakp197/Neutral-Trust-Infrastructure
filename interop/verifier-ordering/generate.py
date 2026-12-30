"""Build the verifier-ordering fixtures: real logs, real quorum signatures.

    .venv/bin/python interop/verifier-ordering/generate.py

The key material is generated per run and never committed; the fixtures keep the
public keys, the signed records and the commits. A regenerated set has different
bytes and the same expected answers, so `cases.json` is stable across runs while
`MANIFEST.sha256` is not.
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
LOGICAL_ID_B = "verifier:example:authz-b"
INSTANT = "2027-05-01T09:59:30Z"
BASE_SOURCE = ROOT / "interop" / "revocation-application" / "base"
# Replica state and the verifier's private key are working files: they are
# regenerated per run and are never part of the published package.
STATE = pathlib.Path(tempfile.mkdtemp(prefix="nti-verifier-ordering-"))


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
    if (HERE / "base").exists():
        shutil.rmtree(HERE / "base")
    if (HERE / "keys").exists():
        shutil.rmtree(HERE / "keys")
    (HERE / "base").mkdir()
    (HERE / "keys").mkdir()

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
    status = load("base/authority-state.json")

    public, secret = ML_DSA_87.keygen()
    key_path = STATE / "verifier.key"
    key_path.write_text(secret.hex(), encoding="utf-8")
    key_path.chmod(stat.S_IRUSR | stat.S_IWUSR)
    (HERE / "keys" / "VERIFIER.pub").write_text(public.hex(), encoding="utf-8")

    base_keyring = load("base/keyring.json")
    keyring = {"schema": base_keyring.get("schema"), "keys": list(base_keyring["keys"])}
    keyring["keys"].append({"key_id": key_id(public), "public_key": public.hex()})

    def build(sequence: int, applied_at: str, event_id: str, epoch: int = 1, schema2: bool = True) -> dict:
        if schema2:
            document = revocation_applied.build_v2(
                VERIFIER_ID,
                LOGICAL_ID,
                applied_at,
                status_source="registry:example:authority",
                status_record=status,
                event_id=event_id,
                epoch=epoch,
                sequence=sequence,
            )
        else:
            document = revocation_applied.build(
                VERIFIER_ID,
                applied_at,
                status_source="registry:example:authority",
                status_record=status,
            )
        return revocation_applied.sign_file(document, key_path)

    subject = revocation_applied.statement_digest(status)

    # ---------------------------------------------------------------- main log
    log = ReplicatedLog.initialise(
        STATE / "vlog", LOGICAL_ID, ["replica-1", "replica-2", "replica-3"], 2
    )
    for replica in log.replicas.values():
        keyring["keys"].append({"key_id": replica.key_id, "public_key": replica.public_key.hex()})
    write("membership.json", log.membership_document())

    before = build(1, "2027-05-01T09:45:00Z", "urn:nti:event:applied-before")
    write("applied-before.json", before)
    commit_before = log.submit(
        kind=ordering.KIND_REVOCATION_APPLIED,
        event_id=before["event"]["id"],
        record_digest=digest(before),
        subject_digest=subject,
    )
    write("commit-applied-before.json", commit_before)

    decision = log.submit(
        kind=ordering.KIND_AUTHORIZATION_DECISION,
        event_id="urn:nti:event:decision-1",
        record_digest=digest(load("base/receipt.json")),
        subject_digest=subject,
    )
    write("commit-decision-1.json", decision)

    after = build(3, "2027-05-01T10:30:00Z", "urn:nti:event:applied-after")
    write("applied-after.json", after)
    commit_after = log.submit(
        kind=ordering.KIND_REVOCATION_APPLIED,
        event_id=after["event"]["id"],
        record_digest=digest(after),
        subject_digest=subject,
    )
    write("commit-applied-after.json", commit_after)

    checkpoint = log.checkpoint()
    write("checkpoint-3.json", checkpoint)
    anchored = json.loads(json.dumps(commit_before))
    anchored["anchor"] = log.inclusion_anchor(1, checkpoint)
    write("commit-applied-before-anchored.json", anchored)
    tampered = json.loads(json.dumps(anchored))
    tampered["anchor"]["path"] = ["0" * 64]
    write("commit-anchor-tampered.json", tampered)

    # an equal timestamp, committed after the decision, in its own log
    log_b = ReplicatedLog.initialise(
        STATE / "vlog-b", LOGICAL_ID_B, ["replica-1", "replica-2", "replica-3"], 2
    )
    for replica in log_b.replicas.values():
        keyring["keys"].append({"key_id": replica.key_id, "public_key": replica.public_key.hex()})
    write("membership-b.json", log_b.membership_document())
    decision_b = log_b.submit(
        kind=ordering.KIND_AUTHORIZATION_DECISION,
        event_id="urn:nti:event:decision-b",
        record_digest=digest(load("base/receipt.json")),
        subject_digest=subject,
    )
    write("commit-decision-b.json", decision_b)
    after_b = revocation_applied.build_v2(
        VERIFIER_ID,
        LOGICAL_ID_B,
        "2027-05-01T10:30:00Z",
        status_source="registry:example:authority",
        status_record=status,
        event_id="urn:nti:event:applied-after-b",
        epoch=1,
        sequence=2,
    )
    after_b = revocation_applied.sign_file(after_b, key_path)
    write("applied-after-b.json", after_b)
    write(
        "commit-applied-after-b.json",
        log_b.submit(
            kind=ordering.KIND_REVOCATION_APPLIED,
            event_id=after_b["event"]["id"],
            record_digest=digest(after_b),
            subject_digest=subject,
        ),
    )
    equal_b = revocation_applied.build_v2(
        VERIFIER_ID,
        LOGICAL_ID_B,
        INSTANT,
        status_source="registry:example:authority",
        status_record=status,
        event_id="urn:nti:event:applied-equal",
        epoch=1,
        sequence=3,
    )
    equal_b = revocation_applied.sign_file(equal_b, key_path)
    write("applied-equal.json", equal_b)
    commit_equal = log_b.submit(
        kind=ordering.KIND_REVOCATION_APPLIED,
        event_id=equal_b["event"]["id"],
        record_digest=digest(equal_b),
        subject_digest=subject,
    )
    write("commit-applied-equal.json", commit_equal)

    # a second epoch in the main log
    log.advance_epoch(2)
    epoch2 = build(4, "2027-05-01T10:30:00Z", "urn:nti:event:applied-epoch-2", epoch=2)
    write("applied-epoch-2.json", epoch2)
    commit_epoch2 = log.submit(
        kind=ordering.KIND_REVOCATION_APPLIED,
        event_id=epoch2["event"]["id"],
        record_digest=digest(epoch2),
        subject_digest=subject,
    )
    write("commit-applied-epoch-2.json", commit_epoch2)

    # ------------------------------------------------------------------- forks
    fork = STATE / "vlog-fork"
    shutil.copytree(STATE / "vlog", fork)
    for replica_id in ("replica-1", "replica-2", "replica-3"):
        (fork / "replicas" / replica_id / "log.jsonl").write_text("", encoding="utf-8")
        (fork / "replicas" / replica_id / "signed.json").write_text("{}", encoding="utf-8")
    (fork / "committed.jsonl").write_text("", encoding="utf-8")
    (fork / "index.json").write_text("{}", encoding="utf-8")
    (fork / "checkpoints.jsonl").write_text("", encoding="utf-8")
    (fork / "epoch").write_text("1\n", encoding="utf-8")
    forked_log = ReplicatedLog.load(fork)
    # Position 1 of this history commits a *different* record from position 1 of
    # the main log, so the entry digests differ and the decision that chains from
    # one of them does not chain from the other.
    forked = revocation_applied.build_v2(
        VERIFIER_ID,
        LOGICAL_ID,
        "2027-05-01T09:50:00Z",
        status_source="registry:example:authority",
        status_record=status,
        event_id="urn:nti:event:applied-fork",
        epoch=1,
        sequence=1,
    )
    forked = revocation_applied.sign_file(forked, key_path)
    write("applied-fork-position-1.json", forked)
    write(
        "commit-fork-position-1.json",
        forked_log.submit(
            kind=ordering.KIND_REVOCATION_APPLIED,
            event_id=forked["event"]["id"],
            record_digest=digest(forked),
            subject_digest=subject,
        ),
    )
    write(
        "commit-fork-decision.json",
        forked_log.submit(
            kind=ordering.KIND_AUTHORIZATION_DECISION,
            event_id="urn:nti:event:decision-1",
            record_digest=digest(load("base/receipt.json")),
            subject_digest=subject,
        ),
    )

    # -------------------------------------------------------- mutated commits
    short = json.loads(json.dumps(commit_after))
    short["acks"] = short["acks"][:1]
    write("commit-quorum-short.json", short)

    unknown = json.loads(json.dumps(commit_after))
    unknown["acks"] = unknown["acks"][:1] + [dict(unknown["acks"][0], replica_id="replica-9")]
    write("commit-unknown-replica.json", unknown)

    other_verifier = json.loads(json.dumps(commit_after))
    other_verifier["logical_verifier_id"] = LOGICAL_ID_B
    write("commit-other-verifier.json", other_verifier)

    other_record = json.loads(json.dumps(commit_before))
    other_record["entry"]["record_digest"] = digest(epoch2)
    write("commit-other-record.json", other_record)

    legacy = build(1, "2027-05-01T10:30:00Z", "urn:nti:event:legacy", schema2=False)
    write("applied-no-position.json", legacy)

    write(
        "keyring.json",
        {"schema": keyring["schema"], "keys": sorted(keyring["keys"], key=lambda item: item["key_id"])},
    )
    write_manifest()
    print(f"wrote fixtures to {HERE}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
