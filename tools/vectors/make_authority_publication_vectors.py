"""Build append-only publication vectors from the pinned /7 cases.

The endpoint-only case is case 01 from the authorization matrix: a current,
signed statement with a next_update but no append-only record. The published
case is case 31: the historical statement and the later revocation statement are
copied byte-for-byte so the receipt, grant and signatures stay pinned. Only the
publication checkpoint is new; its key is throwaway, like the other vectors.

    python tools/vectors/make_authority_publication_vectors.py
"""

from __future__ import annotations

import json
import pathlib
import shutil
import sys

from dilithium_py.ml_dsa import ML_DSA_87

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "nti-conformance" / "src"))

from nti_conformance.canonical import canonical_bytes, merkle_root, sha256_hex  # noqa: E402

V7 = ROOT / "interop" / "authorization-v7-vectors"
OUT = ROOT / "interop" / "authority-publication-vectors"
ALG = "ML-DSA-87"
LOG_ID = "log:authority:example"
CHECKPOINT_ISSUED = "2027-05-01T19:10:00Z"
PREVIOUS_ISSUED = "2027-05-01T19:05:00Z"


def leaf(statement: dict) -> str:
    body = {k: v for k, v in statement.items() if k != "signature"}
    return sha256_hex(canonical_bytes(body))


def checkpoint(pk_id: str, sk: bytes, size: int, leaves: list[str], issued_at: str) -> dict:
    body = {
        "log_id": LOG_ID,
        "tree_size": size,
        "root_hash": merkle_root(leaves),
        "issued_at": issued_at,
    }
    return {
        **body,
        "signature": {
            "alg": ALG,
            "key_id": pk_id,
            "value": ML_DSA_87.sign(sk, canonical_bytes(body)).hex(),
        },
    }


def publication(entries: list[dict], pk: bytes, sk: bytes, *, previous: bool = True) -> dict:
    pk_id = "sha256:" + sha256_hex(pk)
    leaves = [leaf(entry["statement"]) for entry in entries]
    document = {
        "schema": "nti.authority-publication/1",
        "log_id": LOG_ID,
        "checkpoint": checkpoint(pk_id, sk, len(entries), leaves, CHECKPOINT_ISSUED),
        "entries": [{"leaf_index": index, "statement": entry["statement"]} for index, entry in enumerate(entries)],
    }
    if previous:
        document["previous_checkpoint"] = checkpoint(pk_id, sk, 1, leaves[:1], PREVIOUS_ISSUED)
    return document


def copy_case(source: pathlib.Path, target: pathlib.Path, names: list[str]) -> None:
    target.mkdir(parents=True, exist_ok=True)
    for name in names:
        shutil.copyfile(source / name, target / name)


def main() -> None:
    endpoint = OUT / "endpoint-only"
    published = OUT / "later-revocation"
    copy_case(
        V7 / "01-established",
        endpoint,
        ["receipt.json", "receipt.pub", "keyring.json", "policy.json", "admission.json", "authority-state.json"],
    )
    copy_case(
        V7 / "31-two-statements-latest-wins",
        published,
        ["receipt.json", "receipt.pub", "keyring.json", "policy.json", "admission.json",
         "authority-state-0.json", "authority-state-1.json"],
    )

    pk, sk = ML_DSA_87.keygen()
    (published / "publication.pub").write_bytes((pk.hex() + "\n").encode())
    entries = [
        {"statement": json.loads((published / f"authority-state-{index}.json").read_text())}
        for index in (0, 1)
    ]
    (published / "publication.json").write_text(
        json.dumps(publication(entries, pk, sk), indent=1) + "\n"
    )
    (published / "publication-no-previous.json").write_text(
        json.dumps(publication(entries, pk, sk, previous=False), indent=1) + "\n"
    )
    broken = publication(entries, pk, sk)
    broken["checkpoint"]["root_hash"] = "00" * 32
    body = {k: v for k, v in broken["checkpoint"].items() if k != "signature"}
    broken["checkpoint"]["signature"]["value"] = ML_DSA_87.sign(sk, canonical_bytes(body)).hex()
    (published / "publication-invalid.json").write_text(json.dumps(broken, indent=1) + "\n")

    cases = [
        {
            "name": "endpoint-only",
            "directory": "endpoint-only",
            "expect": "INCONCLUSIVE",
            "why": "a current signed statement with next_update is not an append-only record",
            "args": ["--require-authorized-execution", "--signer-key-id",
                     "sha256:55338e648d9c57473ac2fd6ca28175d06486720e0d5f2deb9f9b8b5a881750bf",
                     "--keyring", "keyring.json", "--policy-file", "policy.json",
                     "--admission", "admission.json", "--authority-state", "authority-state.json",
                     "--require-append-only-revocation"],
        },
        {
            "name": "published-later-revocation",
            "directory": "later-revocation",
            "expect": "FAIL",
            "why": "the append-only record contains the bound later revocation",
            "args": ["--require-authorized-execution", "--signer-key-id",
                     "sha256:55338e648d9c57473ac2fd6ca28175d06486720e0d5f2deb9f9b8b5a881750bf",
                     "--keyring", "keyring.json", "--policy-file", "policy.json",
                     "--admission", "admission.json", "--authority-state", "authority-state-0.json",
                     "--authority-state", "authority-state-1.json",
                     "--require-append-only-revocation",
                     "--authority-publication", "publication.json",
                     "--authority-publication-key", "publication.pub",
                     "--authority-publication-log-id", LOG_ID],
        },
        {
            "name": "published-no-previous-checkpoint",
            "directory": "later-revocation",
            "expect": "INCONCLUSIVE",
            "why": "a signed snapshot without an append-only prefix is not append-only evidence",
            "args": ["--require-authorized-execution", "--signer-key-id",
                     "sha256:55338e648d9c57473ac2fd6ca28175d06486720e0d5f2deb9f9b8b5a881750bf",
                     "--keyring", "keyring.json", "--policy-file", "policy.json",
                     "--admission", "admission.json", "--authority-state", "authority-state-0.json",
                     "--authority-state", "authority-state-1.json",
                     "--require-append-only-revocation",
                     "--authority-publication", "publication-no-previous.json",
                     "--authority-publication-key", "publication.pub",
                     "--authority-publication-log-id", LOG_ID],
        },
        {
            "name": "published-invalid-root",
            "directory": "later-revocation",
            "expect": "INCONCLUSIVE",
            "why": "a checkpoint whose root does not match the entries is not evidence",
            "args": ["--require-authorized-execution", "--signer-key-id",
                     "sha256:55338e648d9c57473ac2fd6ca28175d06486720e0d5f2deb9f9b8b5a881750bf",
                     "--keyring", "keyring.json", "--policy-file", "policy.json",
                     "--admission", "admission.json", "--authority-state", "authority-state-0.json",
                     "--authority-state", "authority-state-1.json",
                     "--require-append-only-revocation",
                     "--authority-publication", "publication-invalid.json",
                     "--authority-publication-key", "publication.pub",
                     "--authority-publication-log-id", LOG_ID],
        },
    ]
    (OUT / "cases.json").write_text(json.dumps(cases, indent=1) + "\n")


if __name__ == "__main__":
    main()
