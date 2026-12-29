"""A status answer the registry signed, checked as a document.

The `receiver_observation` / `observed_status` block inside a receipt is the
issuer's own account of what a status source said. Its fields are committed by
the receipt root, so they cannot be edited after signing, but the account is
still written by the party whose decision is under examination. A verifier that
only reads those fields is checking that the issuer was consistent, not that the
registry answered.

`nti.status-response/1` is that answer as its own signed document. It carries
what the registry read, when it read it, which version answered, and which
subject the answer is about; the reply is signed under the registry's key, which
the receiver pins independently. With that document in hand the receiver can
compare the receipt's claim against a witness instead of taking it.

The four timestamps are different questions and are kept apart:

* `requested_at` -- when the asker asked. Optional, and never used as evidence
  of freshness: a caller controls it.
* `observed_at` -- when the registry formed this answer. This is the one
  freshness is measured against, because it is the registry's own claim about
  its own clock.
* `effective_at` -- when the reported status took effect, which is often earlier
  than `observed_at`: a revocation that happened at 08:55 is still the status at
  09:00. This is the timestamp compared against the decision, never
  `observed_at`.
* `status.revoked_at` -- the effective time of a withdrawal, when there is one.
  When present it must agree with `effective_at`.

Nothing in this module decides a verdict. It returns failures and undecidable
findings for the caller to place in the authority layer, so that a status
question answered by a signed document and a status question answered by the
issuer's own field stay distinguishable in the report.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime

# Where an authority answer came from. The verdict says whether the answer held;
# this says what a receiver is entitled to conclude from it, and they are not the
# same claim. `issuer_account` is the issuer's account of the status, bound into
# the receipt root so it cannot be edited -- still the party under examination.
# `status_source` is the source's own signed answer, verified against a key the
# receiver pinned independently. A receiver that needs the second has to ask for
# it (`--require-status-evidence`, or `status_evidence.require_source_signature`
# in its policy); the default reports which one it got rather than choosing.
EVIDENCE_STATUS_SOURCE = "status_source"
EVIDENCE_ISSUER_ACCOUNT = "issuer_account"
EVIDENCE_UNVERIFIED_SOURCE = "unverified_status_source"
EVIDENCE_ABSENT = "absent"
AUTHORITY_EVIDENCE = (
    EVIDENCE_STATUS_SOURCE,
    EVIDENCE_ISSUER_ACCOUNT,
    EVIDENCE_UNVERIFIED_SOURCE,
    EVIDENCE_ABSENT,
)

from .canonical import canonical_bytes, sha256_hex

STATUS_RESPONSE_SCHEMA = "nti.status-response/1"

REQUIRED = (
    "schema",
    "source_id",
    "source_version",
    "observed_at",
    "subject",
    "status",
    "signature",
)

EXECUTED = ("executed", "active", "ok", "success", "allowed")


def parse_instant(value) -> datetime | None:
    """An RFC 3339 instant with an offset, or None. Naive times are refused.

    A timestamp without an offset cannot be compared with another one, and
    guessing UTC would invent agreement between records that never had it.
    """
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None else None


def status_digest(document: dict) -> str:
    """The digest a receipt binds, over the response body and not its signature."""
    body = {key: value for key, value in document.items() if key != "signature"}
    return sha256_hex(canonical_bytes(body))


@dataclass
class StatusResponse:
    document: dict | None = None
    verified: bool = False
    why: str = ""
    failures: list[str] = field(default_factory=list)
    undecidable: list[str] = field(default_factory=list)
    # Findings that say "this answer does not describe the instant asked about"
    # rather than "this answer is missing a field". The caller turns them into
    # the STALE reason so a reader can tell the two apart without reading prose.
    stale: list[str] = field(default_factory=list)
    signer_key_id: str | None = None
    source: str | None = None

    @property
    def observed_at(self) -> datetime | None:
        return parse_instant((self.document or {}).get("observed_at"))

    @property
    def effective_at(self) -> datetime | None:
        return parse_instant((self.document or {}).get("effective_at"))

    @property
    def status(self) -> dict:
        status = (self.document or {}).get("status")
        return status if isinstance(status, dict) else {}

    @property
    def revoked_at(self) -> datetime | None:
        return parse_instant(self.status.get("revoked_at"))


def load_status_response(
    document: dict,
    verifier,
    public_key: bytes | None,
    keys: dict | None = None,
    *,
    source: str | None = None,
) -> StatusResponse:
    """Check the shape and the signature. Never raises on a bad document."""
    response = StatusResponse(document=document if isinstance(document, dict) else None, source=source)
    if not isinstance(document, dict):
        response.undecidable.append("the status response is not a JSON object")
        return response
    missing = [key for key in REQUIRED if key not in document]
    if missing:
        response.undecidable.append(
            f"the status response is missing {', '.join(missing)}: it is not a "
            f"{STATUS_RESPONSE_SCHEMA} document"
        )
        return response
    if document.get("schema") != STATUS_RESPONSE_SCHEMA:
        response.undecidable.append(
            f"the status response declares schema {document.get('schema')!r}, expected "
            f"{STATUS_RESPONSE_SCHEMA}"
        )
        return response
    if not isinstance(document.get("subject"), dict) or not isinstance(document.get("status"), dict):
        response.undecidable.append("the status response's subject or status is not an object")
        return response
    signature = document.get("signature")
    if not isinstance(signature, dict):
        response.undecidable.append("the status response carries no signature object")
        return response
    response.signer_key_id = signature.get("key_id") if isinstance(signature.get("key_id"), str) else None

    key = public_key
    if key is None and keys and response.signer_key_id:
        key = keys.get(response.signer_key_id)
    if key is None:
        response.undecidable.append(
            "no key was supplied for the status response's signer, so the response is unverified"
        )
        return response
    body = canonical_bytes({k: v for k, v in document.items() if k != "signature"})
    if not verifier(signature.get("alg"), key, signature.get("value") or "", body):
        response.failures.append(
            "the status response's signature does not verify under the supplied key: the bytes are "
            "not a statement by the source they name"
        )
        return response
    response.verified = True
    response.why = "signature verifies under the supplied key"
    return response


def check_against_receipt(
    response: StatusResponse,
    receipt: dict,
    *,
    max_age: int = 0,
    expected_source: str | None = None,
    accepted_versions=None,
) -> tuple[list[str], list[str]]:
    """Compare a loaded response with what the receipt claims it was told.

    Returns (failures, undecidable). A failure is a witness that contradicts the
    receipt; an undecidable finding is one the witness cannot settle either way,
    which is a different thing to report and a different repair.
    """
    failures = list(response.failures)
    undecidable = list(response.undecidable)
    if not response.verified:
        return failures, undecidable
    document = response.document or {}
    observation = receipt.get("receiver_observation") or receipt.get("observed_status") or {}
    if not isinstance(observation, dict):
        observation = {}

    source_id = document.get("source_id")
    if expected_source is not None and source_id != expected_source:
        failures.append(
            f"the status response was signed by {source_id!r}, and this receiver accepts only "
            f"{expected_source!r} as a status source"
        )
    receipt_source = observation.get("source_id")
    if receipt_source is not None and receipt_source != source_id:
        failures.append(
            f"the receipt names {receipt_source!r} as its status source and the signed response is "
            f"from {source_id!r}: the receipt is answered by a witness it does not name"
        )
    if accepted_versions:
        version = document.get("source_version")
        if version not in accepted_versions:
            failures.append(
                f"the signed response claims source_version {version!r}, which this receiver does "
                f"not accept ({', '.join(sorted(map(str, accepted_versions)))})"
            )

    receipt_version = observation.get("source_version")
    if receipt_version is not None and receipt_version != document.get("source_version"):
        failures.append(
            f"the receipt records source_version {receipt_version!r} and the signed response says "
            f"{document.get('source_version')!r}: one of the two is wrong"
        )

    bound = observation.get("response_digest")
    computed = status_digest(document)
    if bound in (None, ""):
        undecidable.append(
            "the receipt binds no response_digest, so the signed response cannot be tied to the "
            "answer the receipt says it used"
        )
    elif bound != computed:
        failures.append(
            f"the receipt binds response_digest {bound} and the signed response hashes to {computed}: "
            "the response produced here is not the answer relied on"
        )

    subject = document.get("subject") or {}
    action = receipt.get("action") if isinstance(receipt.get("action"), dict) else {}
    pairs = (
        ("receipt_id", subject.get("receipt_id"), receipt.get("receipt_id")),
        ("capability_id", subject.get("capability_id"), action.get("capability_id")),
        (
            "capability_token_ref",
            subject.get("capability_token_ref"),
            action.get("capability_token_ref"),
        ),
    )
    for name, declared, actual in pairs:
        if declared is not None and actual is not None and declared != actual:
            failures.append(
                f"the signed response is about {name} {declared!r} and the receipt carries "
                f"{actual!r}: the answer belongs to a different action"
            )

    def stale(finding: str) -> None:
        undecidable.append(finding)
        response.stale.append(finding)

    observed = response.observed_at
    if observed is None:
        undecidable.append(
            "the signed response's observed_at is not an RFC 3339 instant, so its freshness is a "
            "gap rather than an answer"
        )
    else:
        issued = parse_instant(receipt.get("issued_at"))
        if issued is None:
            undecidable.append(
                "the receipt's issued_at is not an RFC 3339 instant, so the response cannot be "
                "placed against the decision"
            )
        else:
            age = (issued - observed).total_seconds()
            if age < 0:
                stale(
                    f"the signed response was observed {abs(int(age))}s after the receipt was issued: "
                    "the ordering is impossible, so one clock or one record is wrong"
                )
            elif max_age > 0 and age > max_age:
                stale(
                    f"the signed response was observed {int(age)}s before issue, beyond the {max_age}s "
                    "freshness window: the answer may have changed since it was read"
                )

    requested = parse_instant(document.get("requested_at"))
    if requested is not None and observed is not None and requested > observed:
        undecidable.append(
            "the signed response was requested after it was observed, which cannot both be true"
        )

    effective = response.effective_at
    revoked = response.revoked_at
    if revoked is not None and effective is not None and revoked != effective:
        failures.append(
            f"the signed response carries two effective times, revoked_at {revoked.isoformat()} and "
            f"effective_at {effective.isoformat()}, that disagree"
        )
    declared_receipt_revoked = parse_instant(observation.get("revoked_at"))
    if revoked is not None and declared_receipt_revoked is not None and revoked != declared_receipt_revoked:
        failures.append(
            "the signed response records the revocation at "
            f"{revoked.isoformat()} and the receipt records {declared_receipt_revoked.isoformat()}: "
            "the witness and the account disagree about when the authority went"
        )

    reason = response.status.get("reason_code")
    receipt_reason = observation.get("reason_code")
    if reason is not None and receipt_reason is not None and reason != receipt_reason:
        failures.append(
            f"the signed response says reason_code {reason!r} and the receipt records "
            f"{receipt_reason!r}: the two answers are not the same answer"
        )

    if reason in EXECUTED and revoked is not None:
        issued = parse_instant(receipt.get("issued_at"))
        if issued is not None and revoked <= issued:
            failures.append(
                f"the signed response reports reason_code {reason!r} and a revocation effective at "
                f"{revoked.isoformat()}, at or before the receipt's issued_at {issued.isoformat()}: "
                "an executed status after the withdrawal cannot both be true"
            )
    return failures, undecidable
