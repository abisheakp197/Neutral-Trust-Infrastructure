"""Eight cases about what a receiver can establish from sealed evidence.

Each case is a signed artifact plus the arguments that read it, so a reader can
check the answer rather than the description of the answer. Two keys are minted
per run and they are genuinely separate: nothing here renames a key id and calls
it a different party. The attacker's receipt is signed by the attacker's key.

The matrix, and the question each row asks:

  clean-no-pin               the bytes are intact and the receiver pins nothing,
                             so the signer's identity is not established
  clean-pinned               the same bytes with the signing key pinned: PASS
  edited-after-sealing       a member changed after the root was signed: FAIL
  evidence-removed-declared  the receipt names a status source and the receiver
                             requires that source's own answer: absent, so
                             INCONCLUSIVE
  attacker-no-pin            a clean receipt by another party, no pin: the bytes
                             are intact and the party is unknown
  attacker-pinned            the same receipt with the victim's key id pinned:
                             FAIL, because a valid signature is not the right one
  unsigned                   no signature: INCONCLUSIVE
  self-declared-pass         the receipt says PASS about itself: no authority to
                             say so, and the claim is ignored

Every receipt is ML-DSA-87. Run from the repository root:

    .venv/bin/python interop/uibc-eight/generate.py
"""

from __future__ import annotations

import hashlib
import json
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[1]
MANIFEST = HERE / "MANIFEST.sha256"
sys.path.insert(0, str(ROOT / "integrations" / "agentic-datacenter"))

import nti_algorithms  # noqa: E402
import nti_receipt  # noqa: E402
from ube_foundation import PqcKeyPair  # noqa: E402

OPERATOR = "org:example-lab"
ACTOR = f"agent:browser-01@{OPERATOR}"
CAPABILITY = "contract:expense-approval"
TOKEN = "del-7f3a91"
RECEIPT_ID = "9a3c1f20-0001-4000-8000-00000000000a"
ISSUED_AT = "2026-12-26T10:00:05Z"
SOURCE = "registry:example-lab:authority"
SOURCE_VERSION = "status/2.3.0"
PAYLOAD = {"amount": 2400, "currency": "USD"}
PAYLOAD_HASH = nti_receipt.sha256_hex(nti_receipt.canonical_bytes(PAYLOAD))


def build(signer, *, action_extra: dict | None = None, observation: bool = True) -> dict:
    action = {
        "actor": ACTOR,
        "capability_id": CAPABILITY,
        "capability_token_ref": TOKEN,
        "payload_hash": PAYLOAD_HASH,
        "signer_id": OPERATOR,
    }
    action.update(action_extra or {})
    leaves = [
        nti_receipt.sha256_hex(nti_receipt.canonical_bytes(action)),
        nti_receipt.sha256_hex(nti_receipt.canonical_bytes({"decision": "Allow"})),
        nti_receipt.sha256_hex(
            nti_receipt.canonical_bytes({"receipt_id": RECEIPT_ID, "issued_at": ISSUED_AT})
        ),
    ]
    body = {
        "schema": "nti.receipt.pq/4",
        "receipt_id": RECEIPT_ID,
        "issued_at": ISSUED_AT,
        "action": action,
        "decision": "Allow",
    }
    if observation:
        status = {
            "recorded_at": "2026-12-26T10:00:00Z",
            "reported_mode": "status_read",
            "response_digest": nti_receipt.sha256_hex(
                nti_receipt.canonical_bytes({"status": "executed"})
            ),
            "revoked_at": None,
            "reason_code": "executed",
            "source_id": SOURCE,
            "source_version": SOURCE_VERSION,
        }
        leaves.insert(2, nti_receipt.sha256_hex(nti_receipt.canonical_bytes(status)))
        body["observed_status"] = status
    body["merkle_root"] = nti_receipt.merkle_root(leaves)
    body["signature"] = {
        "alg": signer.algorithm,
        "key_id": signer.key_id(),
        "value": signer.sign(nti_receipt.canonical_bytes(body)),
    }
    return body


def main() -> int:
    (HERE / "receipts").mkdir(exist_ok=True)
    (HERE / "keys").mkdir(exist_ok=True)

    victim_key = PqcKeyPair()
    victim = nti_algorithms.signer(victim_key)
    attacker_key = PqcKeyPair()
    attacker = nti_algorithms.signer(attacker_key)

    (HERE / "keys" / "VICTIM.pub").write_text(victim_key.public_key_hex() + "\n")
    (HERE / "keys" / "ATTACKER.pub").write_text(attacker_key.public_key_hex() + "\n")
    write_trust_store(victim_key)
    victim_id = victim.key_id()
    assert victim_id != attacker.key_id()

    clean = build(victim)
    edited = json.loads(json.dumps(clean))
    edited["action"]["payload_hash"] = nti_receipt.sha256_hex(
        nti_receipt.canonical_bytes({"amount": 24000, "currency": "USD"})
    )
    unsigned = json.loads(json.dumps(clean))
    unsigned.pop("signature")
    documents = {
        "clean": clean,
        "edited": edited,
        "attacker": build(attacker),
        "unsigned": unsigned,
        "self-declared": build(
            victim, action_extra={"claimed_verdict": "PASS"}, observation=False
        ),
    }
    for name, document in documents.items():
        (HERE / "receipts" / f"{name}.json").write_text(
            json.dumps(document, indent=2, sort_keys=True) + "\n"
        )

    cases = {
        "_comment": [
            "The eight cases of the sealed-evidence matrix. Paths are relative to",
            "interop/uibc-eight/. `signer_identity` is the authorization report's",
            "dimension for the pinned key: `not_established` is the honest answer",
            "when nothing was pinned, and it is neither a PASS nor a FAIL.",
            "`authorization_status` is the receipt's own claim about permission;",
            "`not_established` means no authority was presented, which is what a",
            "self-declared verdict has to look like from outside.",
        ],
        "clean-no-pin": {
            "receipt": "receipts/clean.json",
            "key": "keys/VICTIM.pub",
            "args": [],
            "integrity_verdict": "PASS",
            "authority_verdict": "PASS",
            "final_verdict": "PASS",
            "exit": 0,
            "reasons": [],
            "signer_identity": "not_established",
            "authorization_status": "not_established",
            "why": "the bytes are intact and nothing was pinned, so the party is unknown; the report says so instead of treating a name in the receipt as an identity",
        },
        "clean-pinned": {
            "receipt": "receipts/clean.json",
            "key": "keys/VICTIM.pub",
            "args": ["--signer-key-id", victim_id],
            "integrity_verdict": "PASS",
            "authority_verdict": "PASS",
            "final_verdict": "PASS",
            "exit": 0,
            "reasons": [],
            "signer_identity": "established",
            "authorization_status": "not_established",
            "why": "the same bytes with the signing key pinned: the signer is the party the receiver expected",
        },
        "edited-after-sealing": {
            "receipt": "receipts/edited.json",
            "key": "keys/VICTIM.pub",
            "args": [],
            "integrity_verdict": "FAIL",
            "authority_verdict": "NOT EVALUATED",
            "final_verdict": "FAIL",
            "exit": 1,
            "reasons": ["NOT_EVALUABLE"],
            "signer_identity": "not_established",
            "why": "the effect was changed after the root was signed: the bytes are not the receipt, and the status questions were never reached",
        },
        "evidence-removed-declared": {
            "receipt": "receipts/clean.json",
            "key": "keys/VICTIM.pub",
            "args": ["--require-status-evidence"],
            "integrity_verdict": "PASS",
            "authority_verdict": "INCONCLUSIVE",
            "final_verdict": "INCONCLUSIVE",
            "exit": 2,
            "reasons": ["NOT_EVALUABLE"],
            "signer_identity": "not_established",
            "authorization_status": "not_established",
            "why": "the receipt names a status source and the receiver requires that source's own answer; the answer is absent, so nothing is contradicted and nothing is established",
        },
        "attacker-no-pin": {
            "receipt": "receipts/attacker.json",
            "key": "keys/ATTACKER.pub",
            "args": [],
            "integrity_verdict": "PASS",
            "authority_verdict": "PASS",
            "final_verdict": "PASS",
            "exit": 0,
            "reasons": [],
            "signer_identity": "not_established",
            "authorization_status": "not_established",
            "why": "a clean receipt by another key holder with nothing pinned: the bytes are intact, and intact bytes say nothing about who wrote them",
        },
        "attacker-pinned": {
            "receipt": "receipts/attacker.json",
            "key": "keys/ATTACKER.pub",
            "args": ["--signer-key-id", victim_id],
            "integrity_verdict": "PASS",
            "authority_verdict": "FAIL",
            "final_verdict": "FAIL",
            "exit": 1,
            "reasons": [],
            "signer_identity": "contradicted",
            "authorization_status": "contradicted",
            "why": "the signature is valid under the attacker's own key and it is not the key the receiver pinned: a valid signature proves the statement is theirs, not that they were allowed to make it",
        },
        "unsigned": {
            "receipt": "receipts/unsigned.json",
            "key": "keys/VICTIM.pub",
            "args": [],
            "integrity_verdict": "INCONCLUSIVE",
            "authority_verdict": "NOT EVALUATED",
            "final_verdict": "INCONCLUSIVE",
            "exit": 2,
            "reasons": ["NOT_EVALUABLE"],
            "signer_identity": "not_established",
            "why": "no signature was supplied: nothing about the bytes is established and the status questions were never put",
        },
        "self-declared-pass": {
            "receipt": "receipts/self-declared.json",
            "key": "keys/VICTIM.pub",
            "args": [],
            "integrity_verdict": "INCONCLUSIVE",
            "authority_verdict": "NOT APPLICABLE",
            "final_verdict": "INCONCLUSIVE",
            "exit": 2,
            "reasons": ["NOT_EVALUABLE"],
            "authority_applicable": False,
            "signer_identity": "not_established",
            "authorization_status": "not_established",
            "why": "the receipt asserts claimed_verdict PASS in a signed member and presents no sealed observation and no authority object: the assertion is never read, the authority layer reports NOT APPLICABLE because nothing asked it anything, and the overall answer is INCONCLUSIVE rather than the PASS the receipt asked for",
        },
    }
    (HERE / "cases.json").write_text(json.dumps(cases, indent=2, sort_keys=True) + "\n")
    write_parity(cases)
    write_manifest()
    print(f"wrote {len(documents)} receipts, 2 keys and {len(cases) - 1} cases")
    return 0


def write_parity(cases: dict) -> None:
    """Copy every case into `parity/`, with the arguments that read it.

    The parity runner holds the two implementations to identical bytes and an
    identical argument list, so a case checked in only one language cannot exist.
    """
    root = HERE / "parity"
    root.mkdir(exist_ok=True)
    for name, case in cases.items():
        if name.startswith("_"):
            continue
        directory = root / name
        directory.mkdir(exist_ok=True)
        for existing in directory.iterdir():
            existing.unlink()
        receipt_document = json.loads((HERE / case["receipt"]).read_text(encoding="utf-8"))
        (directory / "receipt.json").write_text(
            json.dumps(receipt_document, indent=2, sort_keys=True) + "\n"
        )
        (directory / "receipt.pub").write_text((HERE / case["key"]).read_text(encoding="utf-8"))
        expected = {
            "args": list(case["args"]),
            "integrity_verdict": case["integrity_verdict"],
            "authority_verdict": case["authority_verdict"],
            "final_verdict": case["final_verdict"],
            "reasons": case["reasons"],
            "exit": case["exit"],
            "why": case["why"],
        }
        for field in ("signer_identity", "authorization_status", "authority_applicable"):
            if field in case:
                expected[field] = case[field]
        (directory / "expected.json").write_text(json.dumps(expected, indent=2, sort_keys=True) + "\n")


def write_trust_store(victim_key) -> None:
    """The issuers this example receiver accepts, and their keys.

    Regenerating the UIBC keys regenerates the store, so a pinned `key_id` and
    the key it labels cannot drift apart. The attacker's key is deliberately
    absent: it is a valid key, not an accepted one. The review set's issuer is
    included so the same receiver can read the halt cases, which is the point of
    a trust store rather than a single pin.
    """
    public = bytes.fromhex(victim_key.public_key_hex())
    issuers = [_issuer("org:example-lab", public)]
    review = HERE.parent / "review-2026-12" / "keys" / "ISSUER.pub"
    if review.exists():
        issuers.append(_issuer("org:review-lab", bytes.fromhex(review.read_text().strip())))
    store = {
        "schema": "nti.trust.issuers/1",
        "policy_id": "org:example-lab:accepted-issuers:2026-12",
        "issuers": issuers,
    }
    (HERE / "trust-store.json").write_text(
        json.dumps(store, indent=1, sort_keys=True) + "\n", encoding="utf-8"
    )


def _issuer(issuer_id: str, public: bytes) -> dict:
    return {
        "issuer_id": issuer_id,
        # This reference receiver accepts any actor and capability from a key it
        # recognises. An integrating receiver narrows these lists; an absent
        # authority member means key recognition only, not unlimited authority.
        "authority": {"capabilities": ["*"], "actors": ["*"]},
        "keys": [
            {
                "key_id": nti_algorithms.key_id(public),
                "public_key": public.hex(),
                "not_before": "2026-01-01T00:00:00Z",
                "not_after": None,
                "status": "active",
                "revoked_at": None,
                "superseded_by": None,
            }
        ],
    }


def write_manifest() -> None:
    lines = []
    for path in sorted(HERE.rglob("*")):
        if not path.is_file() or path == MANIFEST or "__pycache__" in path.parts:
            continue
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        lines.append(f"{digest}  {path.relative_to(HERE).as_posix()}")
    MANIFEST.write_text("\n".join(lines) + "\n")


if __name__ == "__main__":
    if "--manifest-only" in sys.argv[1:]:
        write_manifest()
        print(f"wrote {MANIFEST.relative_to(ROOT)}")
        raise SystemExit(0)
    raise SystemExit(main())
