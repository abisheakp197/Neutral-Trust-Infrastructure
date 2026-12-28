"""Receiver-side reliance decisions: a bounded HOLD, a trust store, a signature.

This module is receiver policy, not evidence. It reads a verifier report and a
`nti.receiver.policy/1` document, and writes a `nti.receiver.decision/1` record.
It never re-derives a verdict: the evidence verdict is copied into `evidence`,
and everything this module decides lives under `disposition`. A receiver that
uses it can hand the same record to a counterparty, an auditor or a court and
show which policy produced which answer; the optional attestation is signed by
the receiver, so the record can be checked without trusting the receiver's
database.

Three governance rules are enforced here, and none belongs in the receipt:

* A HOLD is a bounded conditional non-acceptance. It names an owner, a condition
  and a deadline. Missing or meaningless metadata makes the decision
  `NOT_EVALUABLE` rather than a silently open hold, and a hold whose deadline has
  passed is `REFUSE`. Nothing ages into `ACCEPT_EVIDENCE_ONLY`: only a fresh
  decision, over current evidence and policy, can.
* The evaluation instant is the one the receiver's policy selects. It is copied
  from the verifier's answer, alongside the member it came from. Verifier
  wall-clock time is never substituted, and the other instants the evidence
  carries are recorded separately so a later reader can tell them apart.
* The key a receipt names is checked against the receiver's issuer trust store
  before the report is read. A key the receiver does not accept, or one that was
  revoked before the receipt was dated, turns the decision into `REFUSE` even if
  the signature is valid. That is a receiver reason, not an evidence verdict,
  and it is recorded as one.

The record schema is `nti.receiver.decision/1`; the input policy is
`nti.receiver.policy/1`, the same schema the evidence service loads. Both are
receiver-side artefacts. Neither is a normative receipt, and neither is signed
evidence.
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
from datetime import datetime, timedelta, timezone

from . import authorization, jcs

ACCEPT = "ACCEPT_EVIDENCE_ONLY"
HOLD = "HOLD"
REFUSE = "REFUSE"
DISPOSITIONS = (ACCEPT, HOLD, REFUSE)

DECISION_SCHEMA = "nti.receiver.decision/1"
POLICY_SCHEMA = "nti.receiver.policy/1"
ATTESTATION_ALG = "ML-DSA-87"

# Whether the receiver could form a lawful decision. `NOT_EVALUABLE` here is a
# receiver outcome, not the evidence reason code; that one stays in
# `evidence.reasons` and is copied, never written, by this module.
COMPLETE = "COMPLETE"
NOT_EVALUABLE = "NOT_EVALUABLE"

OPEN = "open"
EXPIRED = "expired"
INVALID = "invalid"

# Which receipt member each policy-selected instant is read from. The verifier
# is the authority on this answer; the map is used only to name the policy basis
# when the report does not carry one. It is built in `authorization.POLICIES`
# order so a new instant policy cannot be added to the verifier and silently
# refused here.
INSTANT_SOURCES = dict(
    zip(
        authorization.POLICIES,
        (
            "receipt.issued_at",
            "observed_status.recorded_at",
            "acceptance.accepted_at",
            "--evaluate-at",
        ),
    )
)

# Members the policy schema defines. The evidence service uses domain,
# trust_store, replay_policy, authorization, required_evidence and
# require_post_quantum; the reliance gate adds evaluation and hold. One schema,
# two consumers, and a member that neither knows is refused rather than ignored.
POLICY_MEMBERS = {
    "schema",
    "policy_id",
    "domain",
    "trust_store",
    "replay_policy",
    "authorization",
    "required_evidence",
    "require_post_quantum",
    "evaluation",
    "hold",
}

# The reference gate's own policy. An integrating receiver replaces every value
# with one it can defend: a role it actually staffs, a condition it can check,
# and a window it is willing to honour. `deadline_seconds` is resolved against
# the receiver's decision time, so the recorded deadline is absolute and the
# decision is reproducible. A saved policy should also carry `domain` and a
# `trust_store`; the in-memory default pins per case so the sealed-evidence
# matrix still shows what an unpinned key means.
DEFAULT_POLICY = {
    "schema": POLICY_SCHEMA,
    "policy_id": "nti.receiver.reference-gate/1",
    "domain": "org-to-org",
    "evaluation": {"policy": "authority-at-signing"},
    "hold": {
        "owner": "role:receiver-trust-desk",
        "condition": (
            "establish the missing identity or authority evidence, then take a new "
            "decision over current evidence and policy"
        ),
        "deadline_seconds": 7 * 24 * 60 * 60,
    },
}


def parse_instant(value) -> datetime | None:
    """An RFC 3339 instant with an offset, or nothing. A bare date is not one."""
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None else None


def fmt(moment: datetime | None) -> str | None:
    if moment is None:
        return None
    return moment.astimezone(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _meaningful(value) -> bool:
    return isinstance(value, str) and bool(value.strip())


def policy_document(policy: dict | None) -> dict:
    """Accept a `nti.receiver.policy/1` document, or fall back to the reference.

    The schema is checked here so a service policy and a gate policy cannot
    drift into two dialects: both are `nti.receiver.policy/1`, and a member
    neither consumer defines is an error rather than a silent no-op.
    """
    if policy is None:
        return DEFAULT_POLICY
    if not isinstance(policy, dict):
        raise ValueError("receiver policy is not an object")
    if policy.get("schema") != POLICY_SCHEMA:
        raise ValueError(
            f"receiver policy declares schema {policy.get('schema')!r}, expected {POLICY_SCHEMA!r}"
        )
    unknown = set(policy) - POLICY_MEMBERS
    if unknown:
        raise ValueError(f"receiver policy carries unknown members: {sorted(unknown)}")
    evaluation = policy.get("evaluation") or {}
    if not isinstance(evaluation, dict):
        raise ValueError("receiver policy evaluation must be an object")
    policy_name = evaluation.get("policy", "authority-at-signing")
    if policy_name not in INSTANT_SOURCES:
        raise ValueError(
            f"evaluation policy {policy_name!r} is not one this receiver implements: "
            f"{sorted(INSTANT_SOURCES)}"
        )
    if policy_name == "authority-at-instant" and not _meaningful(evaluation.get("evaluate_at")):
        raise ValueError("evaluation policy authority-at-instant needs evaluation.evaluate_at")
    if policy.get("hold") is not None and not isinstance(policy.get("hold"), dict):
        raise ValueError("receiver policy hold must be an object when present")
    if policy.get("trust_store") is not None and not isinstance(policy.get("trust_store"), dict):
        raise ValueError("receiver policy trust_store must be an object when present")
    return policy


def validate_hold(hold, decided_at: datetime) -> tuple[dict, list[str]]:
    """Return the normalised hold fields and the reasons it is not a lawful hold.

    A hold is lawful only if it names who owns it, what must be true before the
    receiver may accept, and when the hold stops being acted on. Blank strings
    are absent: `" "` is not an owner.
    """
    problems: list[str] = []
    fields: dict[str, str] = {}
    if not isinstance(hold, dict):
        return {}, [
            "the receiver policy carries no hold block, so owner, condition and deadline are all absent"
        ]

    owner = hold.get("owner")
    if _meaningful(owner):
        fields["owner"] = owner.strip()
    else:
        problems.append("hold.owner is absent or blank")

    condition = hold.get("condition")
    if _meaningful(condition):
        fields["condition"] = condition.strip()
    else:
        problems.append("hold.condition is absent or blank")

    deadline = parse_instant(hold.get("deadline")) if hold.get("deadline") is not None else None
    seconds = hold.get("deadline_seconds")
    if hold.get("deadline") is not None:
        if deadline is None:
            problems.append(
                f"hold.deadline {hold.get('deadline')!r} is not an RFC 3339 instant with an offset"
            )
    elif seconds is not None:
        if isinstance(seconds, bool) or not isinstance(seconds, (int, float)) or seconds <= 0:
            problems.append("hold.deadline_seconds must be a positive number of seconds")
        else:
            deadline = decided_at + timedelta(seconds=seconds)
    else:
        problems.append("hold.deadline is absent and no hold.deadline_seconds was given")
    if deadline is not None:
        fields["deadline"] = fmt(deadline)

    return fields, problems


def evidence_view(report: dict) -> dict:
    """The verifier's answer, copied. No disposition is written into this block.

    `dimensions` and the two derived lists are copied states, not a new verdict.
    They exist because `reasons` can be empty for a failure that lives in a
    dimension: a revocation contradiction is a `FAIL` with no reason string, and
    a reader should not have to infer which layer refused it.
    """
    claims = report.get("claims") if isinstance(report.get("claims"), dict) else None
    dimensions = (claims or {}).get("dimensions") or {}
    states = {
        name: (dimension or {}).get("state")
        for name, dimension in dimensions.items()
        if isinstance(dimension, dict)
    }
    identity = states.get("signer_identity")
    return {
        "final_verdict": report.get("final_verdict"),
        "reasons": list(report.get("reasons") or []),
        "integrity_verdict": report.get("integrity_verdict"),
        "authority_verdict": report.get("authority_verdict"),
        "signer_identity": identity,
        "authorization_status": report.get("authorization_status"),
        "dimensions": states,
        "contradicted_dimensions": sorted(name for name, state in states.items() if state == "contradicted"),
        "not_established_dimensions": sorted(
            name for name, state in states.items() if state == "not_established"
        ),
    }


def disposition_from_evidence(report: dict) -> str:
    """The receiver policy's reading of a verdict, before any hold is bounded."""
    verdict = report.get("final_verdict")
    if verdict == "FAIL":
        return REFUSE
    if verdict == "INCONCLUSIVE":
        return HOLD
    claims = report.get("claims") if isinstance(report.get("claims"), dict) else None
    dimensions = (claims or {}).get("dimensions") or {}
    identity = (dimensions.get("signer_identity") or {}).get("state")
    return ACCEPT if identity == "established" else HOLD


def _reported_instant(report: dict) -> tuple[str | None, str | None]:
    """The evaluation instant the verifier used, and the member it came from."""
    claims = report.get("claims") if isinstance(report.get("claims"), dict) else None
    if not claims:
        return None, None
    time = claims.get("time") if isinstance(claims.get("time"), dict) else None
    instant = (time or {}).get("instant") if time else None
    if instant is None:
        instant = claims.get("instant")
    source = (time or {}).get("instant_source")
    return instant, source


def evaluation_record(
    report: dict,
    receipt: dict,
    *,
    policy_name: str,
    explicit_instant: str | None,
    observed_at: datetime,
    decided_at: datetime,
) -> dict:
    """The instant the receiver's policy selected, beside every other instant.

    The readings are kept apart on purpose:

        authority effective time   authority.authorized_at / expires_at / revoked_at
        receipt issued time        receipt.issued_at
        receipt observation time   observed_status.recorded_at
        receiver observation time  when this receiver read the evidence
        receiver acceptance time   when this receiver recorded its decision
        verifier processing time   never substituted; recorded as absent

    `revoked_at` is the effective time at which the issuing authority declares
    withdrawal. It is not a request, transmission, processing or observation
    time, and this record does not relabel it as one.
    """
    instant, source = _reported_instant(report)
    if source is None:
        source = "--evaluate-at" if explicit_instant else INSTANT_SOURCES.get(policy_name)

    basis = None
    claims = report.get("claims") if isinstance(report.get("claims"), dict) else None
    if instant is None and claims:
        dimension = (claims.get("dimensions") or {}).get("evaluation_time_validity") or {}
        basis = dimension.get("basis")

    status = receipt.get("observed_status") or receipt.get("receiver_observation") or {}
    status = status if isinstance(status, dict) else {}
    authority = receipt.get("authority") if isinstance(receipt.get("authority"), dict) else {}

    record = {
        "policy": policy_name,
        "policy_source": source,
        "instant": instant,
        "instant_source": source,
        "verifier_time_used": False,
        "instants": {
            "authority_effective": {
                "authorized_at": authority.get("authorized_at"),
                "expires_at": authority.get("expires_at"),
                "revoked_at": status.get("revoked_at"),
            },
            "receipt_issued_at": receipt.get("issued_at"),
            "receipt_observation_at": status.get("recorded_at"),
            "receiver_observed_at": fmt(observed_at),
            "receiver_acceptance_at": fmt(decided_at),
            "verifier_processing_at": None,
        },
    }
    if instant is None:
        record["missing_reason"] = basis or "the verifier report carries no policy-selected evaluation instant"
    return record


def decide(
    report: dict,
    receipt: dict,
    *,
    policy: dict | None = None,
    observed_at: datetime,
    decided_at: datetime,
    case: str | None = None,
    inputs: dict | None = None,
    explicit_instant: str | None = None,
    trust: dict | None = None,
) -> dict:
    """Turn one verifier report into one receiver decision record.

    `trust` is the receiver's key-acceptance answer, computed by the caller
    against its own `nti.trust.issuers/1` store. It is separate from `evidence`
    because "the bytes verify" and "I accept the key that made them" are
    different questions. A non-accepted key refuses even a clean PASS.
    """
    gate = policy_document(policy)
    evaluation_policy = (gate.get("evaluation") or {}).get("policy", "authority-at-signing")
    base = disposition_from_evidence(report)
    evaluation = evaluation_record(
        report,
        receipt,
        policy_name=evaluation_policy,
        explicit_instant=explicit_instant,
        observed_at=observed_at,
        decided_at=decided_at,
    )

    record = {
        "schema": DECISION_SCHEMA,
        "case": case,
        "gate_policy_id": gate.get("policy_id"),
        "evidence": evidence_view(report),
        "evaluation": evaluation,
        "disposition": base,
        "decision_status": COMPLETE,
        "accepted": base == ACCEPT,
        "hold": None,
        "recorded_at": fmt(decided_at),
    }
    if evaluation["instant"] is None and base != REFUSE:
        # Without the instant its policy selected, a receiver cannot reproduce
        # freshness or revocation later. It may still be non-acceptance, but it
        # is not a complete decision, and it is never an acceptance.
        record["decision_status"] = NOT_EVALUABLE
        if base == ACCEPT:
            record.update(disposition=HOLD, accepted=False)
            base = HOLD
    if inputs is not None:
        record["inputs"] = inputs
    if trust is not None:
        record["trust"] = trust
        if trust.get("accepted") is False and base != REFUSE:
            record.update(
                disposition=REFUSE,
                accepted=False,
                reliance={
                    "reason": trust.get("reason"),
                    "detail": trust.get("detail"),
                },
            )
            base = REFUSE

    if base == REFUSE:
        return record
    if base == ACCEPT:
        return record

    fields, problems = validate_hold(gate.get("hold"), decided_at)
    if problems:
        record.update(
            disposition=REFUSE,
            accepted=False,
            decision_status=NOT_EVALUABLE,
            hold={
                "state": INVALID,
                "owner": fields.get("owner"),
                "condition": fields.get("condition"),
                "deadline": fields.get("deadline"),
                "problems": problems,
                "re_evaluation_required": True,
            },
        )
        return record

    deadline = parse_instant(fields["deadline"])
    # The deadline boundary belongs to expiry, as the revocation boundary
    # belongs to failure: a hold that ends exactly at the decision instant has
    # ended, and must not be read as still open.
    if decided_at >= deadline:
        record.update(
            disposition=REFUSE,
            accepted=False,
            hold={
                **fields,
                "state": EXPIRED,
                "problems": [],
                "re_evaluation_required": True,
            },
        )
        return record

    record["hold"] = {
        **fields,
        "state": OPEN,
        "problems": [],
        "re_evaluation_required": False,
    }
    return record


# --- optional receiver attestation ----------------------------------------


def key_id(public_key: bytes) -> str:
    return "sha256:" + hashlib.sha256(public_key).hexdigest()


def _load_signing_key(path: str | os.PathLike) -> tuple[bytes, bytes]:
    """A secret key from a file only the receiver can read.

    A signing key that is group- or world-readable is a finding, not a
    convenience, so the file mode is part of loading it.
    """
    mode = stat.S_IMODE(os.stat(path).st_mode)
    if mode & 0o077:
        raise ValueError(f"{path}: signing key is mode {mode:o}; it must not be group- or world-readable")
    with open(path, encoding="utf-8") as handle:
        text = handle.read().strip()
    try:
        secret = bytes.fromhex(text)
    except ValueError as exc:
        raise ValueError(f"{path}: signing key is not hex") from exc
    from dilithium_py.ml_dsa import ML_DSA_87

    return secret, ML_DSA_87.pk_from_sk(secret)


def attest(record: dict, secret_key: bytes, public_key: bytes) -> dict:
    """Sign the record body with the receiver's ML-DSA-87 key.

    The signature covers the canonical JSON of every member except
    `attestation`, so a reader can recompute it. It makes the record
    tamper-evident and attributable to the receiver; it does not make the
    receiver correct.
    """
    from dilithium_py.ml_dsa import ML_DSA_87

    body = {name: value for name, value in record.items() if name != "attestation"}
    signature = ML_DSA_87.sign(secret_key, jcs.canonicalize(body))
    signed = dict(record)
    signed["attestation"] = {
        "alg": ATTESTATION_ALG,
        "key_id": key_id(public_key),
        "value": signature.hex(),
    }
    return signed


def sign_record(record: dict, key_path: str | os.PathLike) -> dict:
    secret, public = _load_signing_key(key_path)
    return attest(record, secret, public)


def verify_attestation(record: dict, public_key: bytes) -> bool:
    from dilithium_py.ml_dsa import ML_DSA_87

    attestation = record.get("attestation")
    if not isinstance(attestation, dict) or attestation.get("alg") != ATTESTATION_ALG:
        return False
    if attestation.get("key_id") != key_id(public_key):
        return False
    try:
        signature = bytes.fromhex(attestation.get("value") or "")
    except ValueError:
        return False
    body = {name: value for name, value in record.items() if name != "attestation"}
    try:
        return bool(ML_DSA_87.verify(public_key, jcs.canonicalize(body), signature))
    except (TypeError, ValueError):
        return False
