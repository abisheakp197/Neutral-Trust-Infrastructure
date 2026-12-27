"""The review cases, as signed artifacts rather than descriptions.

Each case exists because a verdict alone cannot show whether the question was
put. A receipt refused for the wrong reason, or passed without the check being
reached, produces the same word as a correct answer, so the useful artifact is a
receipt plus the exact command that reads it.

  revoked-allow-executed     a decision Allow whose own status carries a
                             revocation effective before the receipt was issued,
                             labelled "executed". The timestamp decides.
  deny-sealed-zero-arrivals  a Deny over a sealed window with no arrival: the
                             halt working, which is a pass.
  deny-with-arrival          a Deny over a sealed window with an arrival: the
                             halt contradicted.
  wrong-signing-key          a receipt re-signed by a key its own root does not
                             name.
  unsigned                   the same receipt with the signature removed.

The status responses are separate signed documents under the registry's key, so
a receiver can compare the receipt's account with a witness.

Every receipt is ML-DSA-87. Public halves are published beside the artifacts.
Run from the repository root:

    python interop/review-2026-12/generate.py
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

# A sentinel, because `None` already means "the default label for this decision"
# and the point of one case is that no label is recorded at all.
_ABSENT = "__absent__"

OPERATOR = "org:example-lab"
ACTOR = f"agent:browser-01@{OPERATOR}"
CAPABILITY = "contract:expense-approval"
TOKEN = "del-7f3a91"
LOG = "log:receiver:tool-host:example-lab:2026-12-26"
SOURCE = "registry:example-lab:authority"
SOURCE_VERSION = "status/2.3.0"
RECEIPT_ID = "9a3c1f20-0001-4000-8000-000000000004"
ISSUED_AT = "2026-12-26T10:00:02Z"
REVOKED_AT = "2026-12-26T09:55:00Z"
PAYLOAD_HASH = nti_receipt.sha256_hex(nti_receipt.canonical_bytes({"amount": 2400, "currency": "USD"}))


def status_response_body(
    reason: str,
    revoked_at,
    observed_at: str = "2026-12-26T10:00:00Z",
    requested_at: str | None = None,
) -> dict:
    """The status source's answer, before signing."""
    return {
        "schema": "nti.status-response/1",
        "source_id": SOURCE,
        "source_version": SOURCE_VERSION,
        "requested_at": requested_at or "2026-12-26T09:59:59Z",
        "observed_at": observed_at,
        "effective_at": revoked_at if revoked_at is not None else observed_at,
        "subject": {
            "receipt_id": RECEIPT_ID,
            "capability_id": CAPABILITY,
            "capability_token_ref": TOKEN,
        },
        "status": {"reason_code": reason, "revoked_at": revoked_at},
    }


def sign_status(body: dict, signer) -> dict:
    document = dict(body)
    document["signature"] = {
        "alg": signer.algorithm,
        "key_id": signer.key_id(),
        "value": signer.sign(nti_receipt.canonical_bytes(body)),
    }
    return document


def status_block(
    body: dict,
    reason,
    revoked_at,
    recorded_at: str = "2026-12-26T10:00:00Z",
) -> dict:
    block = {
        "recorded_at": recorded_at,
        "reported_mode": "status_read",
        "response_digest": nti_receipt.sha256_hex(nti_receipt.canonical_bytes(body)),
        "revoked_at": revoked_at,
        "source_id": SOURCE,
        "source_version": SOURCE_VERSION,
    }
    if reason is not _ABSENT:
        block["reason_code"] = reason
    return block


def v4_receipt(signer, *, decision: str, status: dict, issued_at: str = ISSUED_AT) -> dict:
    action = {
        "actor": ACTOR,
        "capability_id": CAPABILITY,
        "capability_token_ref": TOKEN,
        "payload_hash": PAYLOAD_HASH,
        "signer_id": OPERATOR,
    }
    leaves = [
        nti_receipt.sha256_hex(nti_receipt.canonical_bytes(action)),
        nti_receipt.sha256_hex(nti_receipt.canonical_bytes({"decision": decision})),
        nti_receipt.sha256_hex(nti_receipt.canonical_bytes(status)),
        nti_receipt.sha256_hex(
            nti_receipt.canonical_bytes({"receipt_id": RECEIPT_ID, "issued_at": issued_at})
        ),
    ]
    body = {
        "schema": "nti.receipt.pq/4",
        "receipt_id": RECEIPT_ID,
        "issued_at": issued_at,
        "action": action,
        "decision": decision,
        "observed_status": status,
        "merkle_root": nti_receipt.merkle_root(leaves),
    }
    body["signature"] = {
        "alg": signer.algorithm,
        "value": signer.sign(nti_receipt.canonical_bytes(body)),
    }
    return body


def wimse_v2_receipt(
    signer,
    *,
    decision: str,
    arrivals: int,
    sealed: bool,
    issued_at: str,
    response: dict,
    reason: str | None = None,
    recorded_at: str = "2026-12-26T10:00:00Z",
    revoked_at: str | None = None,
    digest: str | None = None,
) -> dict:
    # `reason_code` is not a required field of the WIMSE observation, so a case
    # that omits it is still a well-formed receipt. It is also not an answer.
    reason_code = ("denied" if decision == "Deny" else "executed") if reason is None else reason
    observation = {
        "arrivals": arrivals,
        "attempt_id": "attempt-0001",
        "log_id": LOG,
        "observation_id": "obs-0001",
        "observed_through": "2026-12-26T10:00:00Z",
        "receipt_id": RECEIPT_ID,
        "recorded_at": recorded_at,
        "response_digest": (
            nti_receipt.sha256_hex(nti_receipt.canonical_bytes(response)) if digest is None else digest
        ),
        "revoked_at": revoked_at,
        "source_id": SOURCE,
        "source_version": SOURCE_VERSION,
        "submission_sealed": sealed,
    }
    if reason_code is not _ABSENT:
        observation["reason_code"] = reason_code
    action = {
        "actor": ACTOR,
        "capability_id": CAPABILITY,
        "capability_token_ref": TOKEN,
        "payload_hash": PAYLOAD_HASH,
    }
    key_id = signer.key_id()
    leaves = [
        nti_receipt.sha256_hex(nti_receipt.canonical_bytes(action)),
        nti_receipt.sha256_hex(nti_receipt.canonical_bytes({"decision": decision})),
        nti_receipt.sha256_hex(nti_receipt.canonical_bytes(observation)),
        nti_receipt.sha256_hex(
            nti_receipt.canonical_bytes({"receipt_id": RECEIPT_ID, "issued_at": issued_at})
        ),
        nti_receipt.sha256_hex(nti_receipt.canonical_bytes({"signing_key_id": key_id})),
    ]
    body = {
        "schema": "nti.receipt.pq/4",
        "profile": "nti.wimse.interop/2",
        "receipt_id": RECEIPT_ID,
        "issued_at": issued_at,
        "action": action,
        "decision": decision,
        "receiver_observation": observation,
        "merkle_root": nti_receipt.merkle_root(leaves),
        "signer_id": OPERATOR,
        "signing_key_id": key_id,
    }
    body["signature"] = {
        "alg": signer.algorithm,
        "value": signer.sign(nti_receipt.canonical_bytes(body)),
    }
    return body


def main() -> int:
    (HERE / "receipts").mkdir(exist_ok=True)
    (HERE / "keys").mkdir(exist_ok=True)

    issuer_key = PqcKeyPair()
    issuer = nti_algorithms.signer(issuer_key)
    registry_key = PqcKeyPair()
    registry = nti_algorithms.signer(registry_key)
    other_key = PqcKeyPair()
    other = nti_algorithms.signer(other_key)
    del other_key

    (HERE / "keys" / "ISSUER.pub").write_text(issuer_key.public_key_hex() + "\n")
    (HERE / "keys" / "REGISTRY.pub").write_text(registry_key.public_key_hex() + "\n")

    body_revoked = status_response_body("executed", REVOKED_AT)
    body_allow = status_response_body("executed", None)
    body_deny = status_response_body("denied", None)
    response_revoked = sign_status(body_revoked, registry)
    response_allow = sign_status(body_allow, registry)

    receipts = {
        "revoked-allow-executed": v4_receipt(
            issuer, decision="Allow", status=status_block(body_revoked, "executed", REVOKED_AT)
        ),
        "deny-sealed-zero-arrivals": wimse_v2_receipt(
            issuer, decision="Deny", arrivals=0, sealed=True, issued_at=ISSUED_AT, response=body_deny
        ),
        "deny-with-arrival": wimse_v2_receipt(
            issuer,
            decision="Deny",
            arrivals=1,
            sealed=True,
            issued_at="2026-12-26T10:00:05Z",
            response=body_deny,
        ),
    }
    clean_allow = wimse_v2_receipt(
        issuer,
        decision="Allow",
        arrivals=1,
        sealed=True,
        issued_at="2026-12-26T10:00:05Z",
        response=body_allow,
    )
    # A real signature under a key the root does not name.
    wrong_key = json.loads(json.dumps(clean_allow))
    wrong_key["signature"] = {
        "alg": other.algorithm,
        "value": other.sign(
            nti_receipt.canonical_bytes({k: v for k, v in wrong_key.items() if k != "signature"})
        ),
    }
    receipts["allow-clean"] = clean_allow
    # Same receipt, no label in the status block. The WIMSE observation does not
    # require one, so this is a well-formed receipt -- and a silent answer.
    receipts["allow-no-label"] = wimse_v2_receipt(
        issuer,
        decision="Allow",
        arrivals=1,
        sealed=True,
        issued_at="2026-12-26T10:00:05Z",
        response=body_allow,
        reason=_ABSENT,
    )
    # The same silence with a revocation recorded 62s before issue: the
    # timestamp decides, and no label is needed to see the contradiction.
    receipts["revoked-allow-no-label"] = wimse_v2_receipt(
        issuer,
        decision="Allow",
        arrivals=1,
        sealed=True,
        issued_at=ISSUED_AT,
        response=body_revoked,
        reason=_ABSENT,
        revoked_at=REVOKED_AT,
    )
    # A readable read that sits outside the freshness window: nothing is
    # contradictory, and nothing establishes the authority at the instant.
    receipts["allow-stale-status"] = wimse_v2_receipt(
        issuer,
        decision="Allow",
        arrivals=1,
        sealed=True,
        issued_at="2026-12-26T10:00:05Z",
        response=body_allow,
        recorded_at="2026-12-26T09:00:00Z",
    )
    # The boundary of the revocation comparison. `revoked_at` equal to
    # `issued_at` is "no later than", so the decision allowed an action on an
    # authority that was already gone at the only instant the receipt names.
    receipts["revoked-at-equals-issued"] = v4_receipt(
        issuer,
        decision="Allow",
        status=status_block(body_revoked, "executed", ISSUED_AT),
        issued_at=ISSUED_AT,
    )
    # The other side of the same comparison: a withdrawal recorded 30s after
    # the decision. The authority was live when the decision was taken, so the
    # decision stands for its own instant and the withdrawal is not a failure.
    receipts["revoked-after-issue"] = v4_receipt(
        issuer,
        decision="Allow",
        status=status_block(body_revoked, "revoked", "2026-12-26T10:00:32Z"),
        issued_at=ISSUED_AT,
    )
    # A status answer the issuer recorded as its own, about a different
    # receipt. The signed bytes are intact and the digest is bound; what fails
    # is that the witness is answering a question nobody asked here.
    body_other_subject = status_response_body("executed", None)
    body_other_subject["subject"]["receipt_id"] = "9a3c1f20-0001-4000-8000-0000000000ff"
    receipts["allow-response-wrong-subject"] = wimse_v2_receipt(
        issuer,
        decision="Allow",
        arrivals=1,
        sealed=True,
        issued_at="2026-12-26T10:00:05Z",
        response=body_other_subject,
    )
    # The receipt's own read is fresh and the signed answer it points at was
    # observed an hour earlier: the receipt is consistent, and the witness
    # says the credential has not been looked at since 09:00.
    body_stale = status_response_body(
        "executed", None, observed_at="2026-12-26T09:00:00Z", requested_at="2026-12-26T08:59:59Z"
    )
    receipts["allow-response-stale"] = wimse_v2_receipt(
        issuer,
        decision="Allow",
        arrivals=1,
        sealed=True,
        issued_at="2026-12-26T10:00:05Z",
        response=body_stale,
    )
    # An empty digest is not a binding. The receipt names the source and the
    # version and leaves the tie to the response blank, so no supplied answer
    # can be shown to be the one relied on.
    receipts["allow-response-unbound"] = wimse_v2_receipt(
        issuer,
        decision="Allow",
        arrivals=1,
        sealed=True,
        issued_at="2026-12-26T10:00:05Z",
        response=body_allow,
        digest="",
    )
    receipts["wrong-signing-key"] = wrong_key
    unsigned = json.loads(json.dumps(clean_allow))
    unsigned.pop("signature")
    receipts["unsigned"] = unsigned

    for name, receipt in receipts.items():
        (HERE / "receipts" / f"{name}.json").write_text(
            json.dumps(receipt, indent=2, sort_keys=True) + "\n"
        )

    tampered = json.loads(json.dumps(response_allow))
    tampered["status"]["reason_code"] = "failed"
    responses = {
        "status-response-revoked": response_revoked,
        "status-response-allow": response_allow,
        "status-response-tampered": tampered,
        "status-response-other-subject": sign_status(body_other_subject, registry),
        "status-response-stale": sign_status(body_stale, registry),
    }
    for name, document in responses.items():
        (HERE / "receipts" / f"{name}.json").write_text(
            json.dumps(document, indent=2, sort_keys=True) + "\n"
        )

    cases = {
        "_comment": [
            "Expected verdicts for the review-2026-12 cases. Paths are relative to",
            "interop/review-2026-12/. NOT EVALUATED means the layer's questions were never put,",
            "which is a different answer from PASS and from FAIL. `reasons` carries the codes",
            "saying why the answer is not a clean PASS: NOT_EVALUABLE (the evidence needed is",
            "absent or unbound) or STALE (it was read and does not describe the instant asked",
            "about). A FAIL carries a code only when a layer above the refusing one never ran.",
        ],
        "revoked-allow-executed": {
            "receipt": "receipts/revoked-allow-executed.json",
            "key": "keys/ISSUER.pub",
            "integrity_verdict": "PASS",
            "authority_verdict": "FAIL",
            "final_verdict": "FAIL",
            "exit": 1,
            "reasons": [],
            "why": "Allow while the status carries a revocation at 09:55, before issue at 10:00:02. The label says executed and the timestamp says otherwise",
        },
        "revoked-allow-executed-with-response": {
            "receipt": "receipts/revoked-allow-executed.json",
            "key": "keys/ISSUER.pub",
            "status_evidence": "receipts/status-response-revoked.json",
            "status_key": "keys/REGISTRY.pub",
            "status_source": "registry:example-lab:authority",
            "integrity_verdict": "PASS",
            "authority_verdict": "FAIL",
            "final_verdict": "FAIL",
            "exit": 1,
            "reasons": [],
            "why": "the source's own signed answer agrees the authority was gone, and the executed label contradicts it",
        },
        "revoked-allow-executed-tampered-response": {
            "receipt": "receipts/revoked-allow-executed.json",
            "key": "keys/ISSUER.pub",
            "status_evidence": "receipts/status-response-tampered.json",
            "status_key": "keys/REGISTRY.pub",
            "status_source": "registry:example-lab:authority",
            "integrity_verdict": "PASS",
            "authority_verdict": "FAIL",
            "final_verdict": "FAIL",
            "exit": 1,
            "reasons": [],
            "why": "the response was edited after signing, so it is not a statement by the source it names",
        },
        "revoked-allow-executed-response-required": {
            "receipt": "receipts/revoked-allow-executed.json",
            "key": "keys/ISSUER.pub",
            "require_status_evidence": True,
            "integrity_verdict": "PASS",
            "authority_verdict": "FAIL",
            "final_verdict": "FAIL",
            "exit": 1,
            "reasons": [],
            "why": "requiring a signed response does not soften the receipt's own self-contradiction",
        },
        "allow-clean": {
            "receipt": "receipts/allow-clean.json",
            "key": "keys/ISSUER.pub",
            "integrity_verdict": "PASS",
            "authority_verdict": "PASS",
            "final_verdict": "PASS",
            "exit": 0,
            "reasons": [],
            "why": "the positive control: intact bytes, a fresh status read from a named source, one arrival, no revocation",
        },
        "allow-clean-with-response": {
            "receipt": "receipts/allow-clean.json",
            "key": "keys/ISSUER.pub",
            "status_evidence": "receipts/status-response-allow.json",
            "status_key": "keys/REGISTRY.pub",
            "status_source": "registry:example-lab:authority",
            "integrity_verdict": "PASS",
            "authority_verdict": "PASS",
            "final_verdict": "PASS",
            "exit": 0,
            "reasons": [],
            "why": "the status source's own signed answer agrees with the receipt on the digest, the source, the version and the subject",
        },
        "allow-clean-tampered-response": {
            "receipt": "receipts/allow-clean.json",
            "key": "keys/ISSUER.pub",
            "status_evidence": "receipts/status-response-tampered.json",
            "status_key": "keys/REGISTRY.pub",
            "status_source": "registry:example-lab:authority",
            "integrity_verdict": "PASS",
            "authority_verdict": "FAIL",
            "final_verdict": "FAIL",
            "exit": 1,
            "reasons": [],
            "why": "an answer edited after signing is not the source's statement, whatever it now says",
        },
        "allow-clean-wrong-source": {
            "receipt": "receipts/allow-clean.json",
            "key": "keys/ISSUER.pub",
            "status_evidence": "receipts/status-response-allow.json",
            "status_key": "keys/REGISTRY.pub",
            "status_source": "registry:other:authority",
            "integrity_verdict": "PASS",
            "authority_verdict": "FAIL",
            "final_verdict": "FAIL",
            "exit": 1,
            "reasons": [],
            "why": "a correctly signed answer from a source this receiver does not accept is still the wrong witness",
        },
        "allow-no-label": {
            "receipt": "receipts/allow-no-label.json",
            "key": "keys/ISSUER.pub",
            "integrity_verdict": "PASS",
            "authority_verdict": "PASS",
            "final_verdict": "PASS",
            "reasons": [],
            "authorization_status": "not_established",
            "exit": 0,
            "why": "a status block that names no outcome leaves the decision unestablished; the bytes are intact and nothing is contradicted, so the verdict stands while the claim does not",
        },
        "revoked-allow-no-label": {
            "receipt": "receipts/revoked-allow-no-label.json",
            "key": "keys/ISSUER.pub",
            "integrity_verdict": "PASS",
            "authority_verdict": "FAIL",
            "final_verdict": "FAIL",
            "reasons": [],
            "exit": 1,
            "why": "Allow with a revocation at 09:55 before issue at 10:00:02 and no label at all: the timestamp decides, so removing the label changes nothing",
        },
        "allow-stale-status": {
            "receipt": "receipts/allow-stale-status.json",
            "key": "keys/ISSUER.pub",
            "integrity_verdict": "PASS",
            "authority_verdict": "INCONCLUSIVE",
            "final_verdict": "INCONCLUSIVE",
            "reasons": ["STALE"],
            "exit": 2,
            "why": "the read is 3605s older than the decision, beyond the 300s window: a readable answer that does not describe the instant asked about",
        },
        "allow-clean-response-required-absent": {
            "receipt": "receipts/allow-clean.json",
            "key": "keys/ISSUER.pub",
            "require_status_evidence": True,
            "integrity_verdict": "PASS",
            "authority_verdict": "INCONCLUSIVE",
            "final_verdict": "INCONCLUSIVE",
            "reasons": ["NOT_EVALUABLE"],
            "exit": 2,
            "why": "requiring the source's signature and not having it leaves the authority question unanswered, not answered favourably",
        },
        "revoked-at-equals-issued": {
            "receipt": "receipts/revoked-at-equals-issued.json",
            "key": "keys/ISSUER.pub",
            "integrity_verdict": "PASS",
            "authority_verdict": "FAIL",
            "final_verdict": "FAIL",
            "exit": 1,
            "reasons": [],
            "why": "the revocation takes effect at the same instant the receipt was issued: 'at or before' is the rule, so the boundary is a failure and not a pass",
        },
        "revoked-after-issue": {
            "receipt": "receipts/revoked-after-issue.json",
            "key": "keys/ISSUER.pub",
            "integrity_verdict": "PASS",
            "authority_verdict": "PASS",
            "final_verdict": "PASS",
            "exit": 0,
            "reasons": [],
            "why": "the withdrawal is recorded 30s after the decision: the authority was live at the only instant the decision claims, and the later withdrawal does not retract it",
        },
        "allow-response-wrong-subject": {
            "receipt": "receipts/allow-response-wrong-subject.json",
            "key": "keys/ISSUER.pub",
            "status_evidence": "receipts/status-response-other-subject.json",
            "status_key": "keys/REGISTRY.pub",
            "status_source": "registry:example-lab:authority",
            "integrity_verdict": "PASS",
            "authority_verdict": "FAIL",
            "final_verdict": "FAIL",
            "exit": 1,
            "reasons": [],
            "why": "the answer is correctly signed, correctly sourced and bound by digest, and it is about a different receipt: the witness settles another question",
        },
        "allow-response-stale": {
            "receipt": "receipts/allow-response-stale.json",
            "key": "keys/ISSUER.pub",
            "status_evidence": "receipts/status-response-stale.json",
            "status_key": "keys/REGISTRY.pub",
            "status_source": "registry:example-lab:authority",
            "integrity_verdict": "PASS",
            "authority_verdict": "INCONCLUSIVE",
            "final_verdict": "INCONCLUSIVE",
            "exit": 2,
            "reasons": ["STALE"],
            "why": "the receipt's own read is fresh and the signed answer behind it was observed 3605s earlier: consistent bytes, an answer that does not describe the instant",
        },
        "allow-response-unbound": {
            "receipt": "receipts/allow-response-unbound.json",
            "key": "keys/ISSUER.pub",
            "status_evidence": "receipts/status-response-allow.json",
            "status_key": "keys/REGISTRY.pub",
            "status_source": "registry:example-lab:authority",
            "integrity_verdict": "PASS",
            "authority_verdict": "INCONCLUSIVE",
            "final_verdict": "INCONCLUSIVE",
            "exit": 2,
            "reasons": ["NOT_EVALUABLE"],
            "why": "the receipt binds an empty response_digest, so a correctly signed answer cannot be shown to be the one relied on",
        },
        "deny-sealed-zero-arrivals": {
            "receipt": "receipts/deny-sealed-zero-arrivals.json",
            "key": "keys/ISSUER.pub",
            "integrity_verdict": "PASS",
            "authority_verdict": "PASS",
            "final_verdict": "PASS",
            "exit": 0,
            "reasons": [],
            "why": "a Deny over a sealed window with no arrival is the halt working, so the claim stands",
        },
        "deny-with-arrival": {
            "receipt": "receipts/deny-with-arrival.json",
            "key": "keys/ISSUER.pub",
            "integrity_verdict": "PASS",
            "authority_verdict": "FAIL",
            "final_verdict": "FAIL",
            "exit": 1,
            "reasons": [],
            "why": "an arrival after the decision refused it is the halt contradicted",
        },
        "wrong-signing-key": {
            "receipt": "receipts/wrong-signing-key.json",
            "key": "keys/ISSUER.pub",
            "integrity_verdict": "FAIL",
            "authority_verdict": "NOT EVALUATED",
            "final_verdict": "FAIL",
            "exit": 1,
            "reasons": ["NOT_EVALUABLE"],
            "why": "a real signature under a key the root does not name: the bytes are not this receipt",
        },
        "unsigned": {
            "receipt": "receipts/unsigned.json",
            "key": "keys/ISSUER.pub",
            "integrity_verdict": "INCONCLUSIVE",
            "authority_verdict": "NOT EVALUATED",
            "final_verdict": "INCONCLUSIVE",
            "exit": 2,
            "reasons": ["NOT_EVALUABLE"],
            "why": "no signature was supplied, so nothing about the bytes is established and the status questions were never put",
        },
    }
    (HERE / "cases.json").write_text(json.dumps(cases, indent=2, sort_keys=True) + "\n")
    write_parity(cases)
    write_manifest()
    print(f"wrote {len(receipts)} receipts, {len(responses)} status responses and cases.json")
    return 0


def write_parity(cases: dict) -> None:
    """Copy every case into `parity/`, with the arguments that read it.

    The two implementations are held to the same bytes and the same argument
    list, so a case that is only checked in one language cannot exist here.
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
        receipt = json.loads((HERE / case["receipt"]).read_text(encoding="utf-8"))
        (directory / "receipt.json").write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n")
        (directory / "receipt.pub").write_text((HERE / case["key"]).read_text(encoding="utf-8"))
        arguments: list[str] = []
        if case.get("status_evidence"):
            (directory / "status-response.json").write_text(
                (HERE / case["status_evidence"]).read_text(encoding="utf-8")
            )
            (directory / "status-response.pub").write_text(
                (HERE / case["status_key"]).read_text(encoding="utf-8")
            )
            arguments += [
                "--status-evidence",
                "status-response.json",
                "--status-evidence-key",
                "status-response.pub",
            ]
        if case.get("status_source"):
            arguments += ["--status-source", case["status_source"]]
        if case.get("require_status_evidence"):
            arguments.append("--require-status-evidence")
        expected = {
            "args": arguments,
            "integrity_verdict": case["integrity_verdict"],
            "authority_verdict": case["authority_verdict"],
            "final_verdict": case["final_verdict"],
            "reasons": case["reasons"],
            "exit": case["exit"],
            "why": case["why"],
        }
        if "authorization_status" in case:
            expected["authorization_status"] = case["authorization_status"]
        (directory / "expected.json").write_text(json.dumps(expected, indent=2, sort_keys=True) + "\n")


def write_manifest() -> None:
    """Pin every generated artifact, so a reader can tell an edit from a rerun."""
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
