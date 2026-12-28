"""Receiver-side reliance decisions: a bounded HOLD and the instant it used.

This module is receiver policy, not evidence. It reads a verifier report and a
receiver gate policy, and writes a decision record. It never re-derives a
verdict: the evidence verdict is copied into `evidence`, and everything this
module decides lives under `disposition`.

Two governance rules are enforced here, and neither belongs in the receipt:

* A HOLD is a bounded conditional non-acceptance. It names an owner, a condition
  and a deadline. Missing or meaningless metadata makes the decision
  `NOT_EVALUABLE` rather than a silently open hold, and a hold whose deadline has
  passed is `REFUSE`. Nothing ages into `ACCEPT_EVIDENCE_ONLY`: only a fresh
  decision, over current evidence and policy, can.
* The evaluation instant is the one the receiver's policy selects. It is copied
  from the verifier's answer, alongside the member it came from. Verifier
  wall-clock time is never substituted, and the other instants the evidence
  carries are recorded separately so a later reader can tell them apart.

The record schema is `nti.receiver.decision/1`; the input policy is
`nti.receiver.gate-policy/1`. Both are receiver-side, implementation-specific
artefacts. Neither is a normative receipt, and neither is signed evidence.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

ACCEPT = "ACCEPT_EVIDENCE_ONLY"
HOLD = "HOLD"
REFUSE = "REFUSE"
DISPOSITIONS = (ACCEPT, HOLD, REFUSE)

DECISION_SCHEMA = "nti.receiver.decision/1"
POLICY_SCHEMA = "nti.receiver.gate-policy/1"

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
# when the report does not carry one.
INSTANT_SOURCES = {
    "authority-at-signing": "receipt.issued_at",
    "authority-at-execution": "observed_status.recorded_at",
    "authority-at-acceptance": "acceptance.accepted_at",
    "authority-at-instant": "--evaluate-at",
}

# The reference gate's own policy. An integrating receiver replaces every value
# with one it can defend: a role it actually staffs, a condition it can check,
# and a window it is willing to honour. `deadline_seconds` is resolved against
# the receiver's decision time, so the recorded deadline is absolute and the
# decision is reproducible.
DEFAULT_GATE_POLICY = {
    "schema": POLICY_SCHEMA,
    "policy_id": "nti.receiver.reference-gate/1",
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


def load_policy(document: dict | None) -> dict:
    """Accept a gate policy document, or fall back to the reference policy.

    The schema is checked so that a service policy (`nti.receiver.policy/1`)
    cannot be handed here by mistake: the two answer different questions.
    """
    if document is None:
        return DEFAULT_GATE_POLICY
    if not isinstance(document, dict):
        raise ValueError("gate policy is not an object")
    if document.get("schema") != POLICY_SCHEMA:
        raise ValueError(
            f"gate policy declares schema {document.get('schema')!r}, expected {POLICY_SCHEMA!r}"
        )
    unknown = set(document) - {"schema", "policy_id", "evaluation", "hold"}
    if unknown:
        raise ValueError(f"gate policy carries unknown members: {sorted(unknown)}")
    evaluation = document.get("evaluation") or {}
    if not isinstance(evaluation, dict):
        raise ValueError("gate policy evaluation must be an object")
    policy_name = evaluation.get("policy", "authority-at-signing")
    if policy_name not in INSTANT_SOURCES:
        raise ValueError(
            f"evaluation policy {policy_name!r} is not one this gate implements: "
            f"{sorted(INSTANT_SOURCES)}"
        )
    if policy_name == "authority-at-instant" and not _meaningful(evaluation.get("evaluate_at")):
        raise ValueError("evaluation policy authority-at-instant needs evaluation.evaluate_at")
    return document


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
            "the gate policy carries no hold block, so owner, condition and deadline are all absent"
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
    """The verifier's answer, copied. No disposition is written into this block."""
    claims = report.get("claims") if isinstance(report.get("claims"), dict) else None
    dimensions = (claims or {}).get("dimensions") or {}
    identity = (dimensions.get("signer_identity") or {}).get("state")
    return {
        "final_verdict": report.get("final_verdict"),
        "reasons": list(report.get("reasons") or []),
        "integrity_verdict": report.get("integrity_verdict"),
        "authority_verdict": report.get("authority_verdict"),
        "signer_identity": identity,
        "authorization_status": report.get("authorization_status"),
    }


def disposition_from_evidence(report: dict) -> str:
    """The gate policy's reading of a verdict, before any hold is bounded."""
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

    The five readings are kept apart on purpose:

        authority effective time   authority.authorized_at / expires_at / revoked_at
        receipt issued time        receipt.issued_at
        receipt observation time   observed_status.recorded_at
        receiver observation time  when this gate read the evidence
        receiver acceptance time   when this gate recorded its decision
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
    if basis is not None:
        record["missing_reason"] = basis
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
) -> dict:
    """Turn one verifier report into one receiver decision record."""
    gate = load_policy(policy)
    evaluation_policy = (gate.get("evaluation") or {}).get("policy", "authority-at-signing")
    base = disposition_from_evidence(report)

    record = {
        "schema": DECISION_SCHEMA,
        "case": case,
        "gate_policy_id": gate.get("policy_id"),
        "evidence": evidence_view(report),
        "evaluation": evaluation_record(
            report,
            receipt,
            policy_name=evaluation_policy,
            explicit_instant=explicit_instant,
            observed_at=observed_at,
            decided_at=decided_at,
        ),
        "disposition": base,
        "decision_status": COMPLETE,
        "accepted": base == ACCEPT,
        "hold": None,
        "recorded_at": fmt(decided_at),
    }
    if inputs is not None:
        record["inputs"] = inputs

    if base != HOLD:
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
