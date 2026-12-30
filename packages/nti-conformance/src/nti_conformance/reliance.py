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
import re
import stat
from datetime import datetime, timedelta, timezone

from . import authorization, jcs, status_evidence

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

# HOLD conditions come in two kinds. A descriptive condition is prose for a
# human owner; a machine-checkable condition names one supported predicate over
# the evidence this receiver already holds. Evaluating a predicate never
# accepts: it says whether the condition that justified the HOLD is now
# satisfied, so a new decision is required now rather than later.
CONDITION_DESCRIPTIVE = "descriptive"
CONDITION_EVIDENCE_DIMENSION = "evidence-dimension"
CONDITION_EVIDENCE_REASON_ABSENT = "evidence-reason-absent"
# A promptness condition is a statement about a separate `nti.promptness.report/1`
# the receiver holds. It is a different kind on purpose: promptness is measured
# beside the evidence, never folded into the evidence verdict.
CONDITION_PROMPTNESS_DIMENSION = "promptness-dimension"
CONDITION_KINDS = (
    CONDITION_DESCRIPTIVE,
    CONDITION_EVIDENCE_DIMENSION,
    CONDITION_EVIDENCE_REASON_ABSENT,
    CONDITION_PROMPTNESS_DIMENSION,
)
CONDITION_MEMBERS = {
    CONDITION_DESCRIPTIVE: frozenset({"kind"}),
    CONDITION_EVIDENCE_DIMENSION: frozenset({"kind", "dimension", "state"}),
    CONDITION_EVIDENCE_REASON_ABSENT: frozenset({"kind", "reason"}),
    CONDITION_PROMPTNESS_DIMENSION: frozenset({"kind", "dimension", "state"}),
}
PROMPTNESS_REPORT_SCHEMA = "nti.promptness.report/1"
DIMENSION_STATES = (
    authorization.ESTABLISHED,
    authorization.CONTRADICTED,
    authorization.NOT_ESTABLISHED,
)
HOLD_MEMBERS = frozenset({"owner", "condition", "deadline", "deadline_seconds", "condition_check"})

# Every source this module can validate today is asserted by the signer or chosen
# by the receiver. None is an independently witnessed timestamp, and the record
# says so rather than implying a trusted clock.
TIME_TRUST_ASSERTED = "asserted"
TIME_TRUST_RECEIVER_SELECTED = "receiver-selected"
ASSERTED_SOURCES = frozenset(
    {"receipt.issued_at", "observed_status.recorded_at", "acceptance.accepted_at"}
)
# Extension keys are namespaced. `nti.*` is reserved for this specification;
# an unknown member there may be security-critical, so it is refused instead of
# being silently ignored. Other namespaces are descriptive only.
EXTENSION_KEY = re.compile(r"^[a-z0-9]+(?:[.-][a-z0-9]+)*/[a-z0-9][a-z0-9._-]*$")
SUPPORTED_EXTENSIONS: frozenset[str] = frozenset()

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
    "receiver_id",
    "domain",
    "trust_store",
    "replay_policy",
    "authorization",
    "required_evidence",
    "require_post_quantum",
    "evaluation",
    "hold",
    "status_evidence",
    "extensions",
}

# `status_evidence` is how a receiver says what kind of status answer it needs.
# The verifier reports what it got (`authority_evidence`); this is the policy
# saying whether that is enough. It is not a verdict input: a receipt that fails
# still fails, and a receipt that is intact but rests on the issuer's own account
# is held rather than refused, because nothing about it is wrong -- something is
# missing that this receiver requires.
STATUS_EVIDENCE_MEMBERS = {"require_source_signature"}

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
    "receiver_id": "nti.reference-gate",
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


def digest(value) -> str:
    """A stable content id for a JSON value, in the same form as key ids."""
    return "sha256:" + hashlib.sha256(jcs.canonicalize(value)).hexdigest()


def _condition_check(check) -> dict:
    """Validate one supported condition predicate, or refuse it.

    The set is deliberately small. A condition is a statement about evidence this
    receiver already has, not a general policy language, so an unrecognised kind
    is an error instead of something that silently never fires. A predicate says
    when the HOLD's condition is satisfied; it never says the evidence is
    acceptable.
    """
    if not isinstance(check, dict):
        raise ValueError("hold.condition_check must be an object")
    kind = check.get("kind")
    if kind not in CONDITION_KINDS:
        raise ValueError(
            f"hold.condition_check.kind {kind!r} is not supported: {list(CONDITION_KINDS)}"
        )
    unknown = set(check) - CONDITION_MEMBERS[kind]
    if unknown:
        raise ValueError(f"hold.condition_check carries unknown members: {sorted(unknown)}")
    if kind == CONDITION_DESCRIPTIVE:
        return {"kind": kind}
    if kind == CONDITION_EVIDENCE_DIMENSION:
        dimension = check.get("dimension")
        if dimension not in authorization.DIMENSIONS:
            raise ValueError(
                f"hold.condition_check.dimension {dimension!r} is not a verifier dimension: "
                f"{list(authorization.DIMENSIONS)}"
            )
        state = check.get("state")
        if state not in DIMENSION_STATES:
            raise ValueError(
                f"hold.condition_check.state {state!r} is not one of {list(DIMENSION_STATES)}"
            )
        return {"kind": kind, "dimension": dimension, "state": state}
    if kind == CONDITION_PROMPTNESS_DIMENSION:
        from . import revocation_promptness as promptness

        dimension = check.get("dimension")
        if dimension not in promptness.DIMENSIONS:
            raise ValueError(
                f"hold.condition_check.dimension {dimension!r} is not a promptness dimension: "
                f"{list(promptness.DIMENSIONS)}"
            )
        state = check.get("state")
        if state not in DIMENSION_STATES:
            raise ValueError(
                f"hold.condition_check.state {state!r} is not one of {list(DIMENSION_STATES)}"
            )
        return {"kind": kind, "dimension": dimension, "state": state}
    reason = check.get("reason")
    if not _meaningful(reason):
        raise ValueError("hold.condition_check.reason is absent or blank")
    return {"kind": kind, "reason": reason.strip()}


def _extensions(raw) -> dict:
    """Validate descriptive policy extensions; refuse reserved or critical ones.

    A policy may carry metadata from another implementation under a namespaced
    key. It is stored with the decision so a reader can see it, but it never
    changes a disposition. The `nti.*` namespace is reserved: an unknown member
    there could be security-critical, so it is refused. A third-party extension
    marked `critical: true` is also refused, because this receiver cannot honour
    a critical instruction it does not implement.
    """
    if not isinstance(raw, dict):
        raise ValueError("receiver policy extensions must be an object")
    normalized: dict[str, dict] = {}
    for key, value in raw.items():
        if not isinstance(key, str) or not EXTENSION_KEY.match(key):
            raise ValueError(
                f"receiver policy extension key {key!r} is not a namespaced 'namespace/name'"
            )
        if key.startswith("nti.") and key not in SUPPORTED_EXTENSIONS:
            raise ValueError(f"receiver policy extension {key!r} is in the reserved nti.* namespace")
        if not isinstance(value, dict):
            raise ValueError(f"receiver policy extension {key!r} must be an object")
        unknown = set(value) - {"critical", "value"}
        if unknown:
            raise ValueError(
                f"receiver policy extension {key!r} carries unknown members: {sorted(unknown)}"
            )
        critical = value.get("critical")
        if not isinstance(critical, bool):
            raise ValueError(f"receiver policy extension {key!r} needs a boolean 'critical'")
        if critical and key not in SUPPORTED_EXTENSIONS:
            raise ValueError(f"receiver policy extension {key!r} is critical but not supported")
        normalized[key] = {"critical": critical, "value": value.get("value")}
    return normalized


def policy_document(policy: dict | None) -> dict:
    """Accept a `nti.receiver.policy/1` document, or fall back to the reference.

    The schema is checked here so a service policy and a gate policy cannot
    drift into two dialects: both are `nti.receiver.policy/1`, and a member
    neither consumer defines is an error rather than a silent no-op. Extension
    metadata is allowed only under a namespaced key; an unknown reserved
    `nti.*` member or a critical third-party extension is refused.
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
    if policy.get("receiver_id") is not None and not _meaningful(policy.get("receiver_id")):
        raise ValueError("receiver policy receiver_id must be a non-empty string when present")
    if policy.get("extensions") is not None:
        _extensions(policy["extensions"])
    evaluation = policy.get("evaluation") or {}
    if not isinstance(evaluation, dict):
        raise ValueError("receiver policy evaluation must be an object")
    unknown_evaluation = set(evaluation) - {"policy", "evaluate_at"}
    if unknown_evaluation:
        raise ValueError(
            f"receiver policy evaluation carries unknown members: {sorted(unknown_evaluation)}"
        )
    policy_name = evaluation.get("policy", "authority-at-signing")
    if policy_name not in INSTANT_SOURCES:
        raise ValueError(
            f"evaluation policy {policy_name!r} is not one this receiver implements: "
            f"{sorted(INSTANT_SOURCES)}"
        )
    if policy_name == "authority-at-instant":
        if not _meaningful(evaluation.get("evaluate_at")):
            raise ValueError("evaluation policy authority-at-instant needs evaluation.evaluate_at")
        if parse_instant(evaluation["evaluate_at"]) is None:
            raise ValueError(
                "evaluation.evaluate_at must be an RFC 3339 instant with an offset"
            )
    elif evaluation.get("evaluate_at") is not None:
        raise ValueError("evaluation.evaluate_at is only valid with authority-at-instant")
    if policy.get("hold") is not None:
        hold = policy["hold"]
        if not isinstance(hold, dict):
            raise ValueError("receiver policy hold must be an object when present")
        unknown_hold = set(hold) - HOLD_MEMBERS
        if unknown_hold:
            raise ValueError(f"receiver policy hold carries unknown members: {sorted(unknown_hold)}")
        if hold.get("condition_check") is not None:
            _condition_check(hold["condition_check"])
    if policy.get("status_evidence") is not None:
        requirement = policy["status_evidence"]
        if not isinstance(requirement, dict):
            raise ValueError("receiver policy status_evidence must be an object when present")
        unknown_status = set(requirement) - STATUS_EVIDENCE_MEMBERS
        if unknown_status:
            raise ValueError(
                f"receiver policy status_evidence carries unknown members: {sorted(unknown_status)}"
            )
        if not isinstance(requirement.get("require_source_signature"), bool):
            raise ValueError(
                "receiver policy status_evidence.require_source_signature must be a boolean"
            )
    if policy.get("trust_store") is not None and not isinstance(policy.get("trust_store"), dict):
        raise ValueError("receiver policy trust_store must be an object when present")
    return policy


def validate_hold(hold, decided_at: datetime) -> tuple[dict, list[str]]:
    """Return the normalised hold fields and the reasons it is not a lawful hold.

    A hold is lawful only if it names who owns it, what must be true before the
    receiver may accept, and when the hold stops being acted on. Blank strings
    are absent: `" "` is not an owner. `condition_check` is optional; without it
    the condition is descriptive, and the record says so.
    """
    problems: list[str] = []
    fields: dict[str, str] = {}
    if not isinstance(hold, dict):
        return {}, [
            "the receiver policy carries no hold block, so owner, condition and deadline are all absent"
        ]

    unknown = set(hold) - HOLD_MEMBERS
    if unknown:
        problems.append(f"hold carries unknown members: {sorted(unknown)}")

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

    check = hold.get("condition_check")
    if check is None:
        fields["condition_kind"] = CONDITION_DESCRIPTIVE
        fields["condition_check"] = None
    else:
        try:
            normalized = _condition_check(check)
        except ValueError as exc:
            problems.append(str(exc))
        else:
            fields["condition_kind"] = normalized["kind"]
            fields["condition_check"] = normalized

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


def evaluate_condition(check: dict | None, report: dict, promptness: dict | None = None) -> dict:
    """Evaluate one supported condition predicate against the current report.

    `satisfied` is true, false or null. Null means the condition is descriptive
    and no machine answer exists. A true answer does not accept anything: it says
    a new decision is due now, and that decision still has to pass the evidence,
    trust and authority checks.
    """
    if not check or check.get("kind") == CONDITION_DESCRIPTIVE:
        return {
            "kind": CONDITION_DESCRIPTIVE,
            "satisfied": None,
            "observed": None,
            "basis": "the condition is descriptive; a receiver decides when it is met",
        }
    claims = report.get("claims") if isinstance(report.get("claims"), dict) else None
    dimensions = (claims or {}).get("dimensions") or {}
    kind = check.get("kind")
    if kind == CONDITION_EVIDENCE_DIMENSION:
        dimension = check["dimension"]
        observed = (dimensions.get(dimension) or {}).get("state")
        satisfied = observed == check["state"]
        return {
            "kind": kind,
            "satisfied": satisfied,
            "observed": observed,
            "expected": check["state"],
            "basis": f"{dimension} is {observed!r}; the condition expects {check['state']!r}",
        }
    if kind == CONDITION_PROMPTNESS_DIMENSION:
        dimension = check["dimension"]
        if promptness is None:
            return {
                "kind": kind,
                "satisfied": None,
                "observed": None,
                "expected": check["state"],
                "basis": (
                    f"no promptness report was supplied, so {dimension} cannot be read; a "
                    "condition that cannot be read is not a satisfied condition"
                ),
            }
        if promptness.get("schema") != PROMPTNESS_REPORT_SCHEMA:
            return {
                "kind": kind,
                "satisfied": None,
                "observed": None,
                "expected": check["state"],
                "basis": (
                    f"the promptness report is {promptness.get('schema')!r}, not "
                    f"{PROMPTNESS_REPORT_SCHEMA!r}"
                ),
            }
        observed = ((promptness.get("dimensions") or {}).get(dimension) or {}).get("state")
        return {
            "kind": kind,
            "satisfied": observed == check["state"],
            "observed": observed,
            "expected": check["state"],
            "basis": (
                f"promptness {dimension} is {observed!r}; the condition expects {check['state']!r}"
            ),
        }
    if kind == CONDITION_EVIDENCE_REASON_ABSENT:
        reasons = [str(reason) for reason in (report.get("reasons") or [])]
        satisfied = check["reason"] not in reasons
        return {
            "kind": kind,
            "satisfied": satisfied,
            "observed": reasons,
            "expected_absent": check["reason"],
            "basis": f"reason {check['reason']!r} is {'absent' if satisfied else 'present'}",
        }
    raise ValueError(f"condition kind {kind!r} is not supported")


def _record_digest(record: dict) -> str:
    """A stable id for the decision body, excluding its own attestation."""
    body = {
        name: value
        for name, value in record.items()
        if name not in ("attestation", "record_digest")
    }
    return digest(body)


def _seal(record: dict) -> dict:
    record["record_digest"] = _record_digest(record)
    return record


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
        # What the authority answer rests on. Copied, not judged: the policy below
        # is where a receiver says whether `issuer_account` is enough for it.
        "authority_evidence": report.get("authority_evidence"),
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


def _requires_source_signature(gate: dict) -> bool:
    """Whether this receiver's policy asks for the status source's own signature."""
    requirement = gate.get("status_evidence") or {}
    return requirement.get("require_source_signature") is True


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

    if instant is None:
        time_trust = None
        time_trust_basis = None
    elif source in ASSERTED_SOURCES:
        time_trust = TIME_TRUST_ASSERTED
        time_trust_basis = (
            "the time is signed evidence from the receipt or its observer; it is asserted, "
            "not an independently witnessed timestamp"
        )
    elif source == "--evaluate-at":
        time_trust = TIME_TRUST_RECEIVER_SELECTED
        time_trust_basis = (
            "the time was selected by receiver policy; it is not an independently witnessed timestamp"
        )
    else:
        time_trust = None
        time_trust_basis = None
    record = {
        "policy": policy_name,
        "policy_source": source,
        "instant": instant,
        "instant_source": source,
        "verifier_time_used": False,
        "time_trust": time_trust,
        "trusted": False,
        "time_trust_basis": time_trust_basis,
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
    supersedes: str | None = None,
) -> dict:
    """Turn one verifier report into one receiver decision record.

    `trust` is the receiver's answer about the signing key and the issuer's
    authority, computed by the caller against its own `nti.trust.issuers/1`
    store. It is separate from `evidence` because "the bytes verify", "I accept
    the key that made them" and "this issuer may speak for this actor and
    capability" are three different questions. A refused key or a refused
    issuer refuses even a clean PASS.

    `supersedes` names the `record_digest` of an earlier decision this one
    replaces. A record is never edited in place; a later record points back, so
    a reader can tell which decision is current without trusting a mutable
    `superseded_by` field.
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
        "receiver": {
            "id": gate.get("receiver_id"),
            "policy_id": gate.get("policy_id"),
            "policy_schema": gate.get("schema"),
            "policy_digest": digest(gate),
        },
        "subject": {
            "case": case,
            "receipt_digest": digest(receipt),
            "report_digest": digest(report),
        },
        "evidence": evidence_view(report),
        "evaluation": evaluation,
        "disposition": base,
        "decision_status": COMPLETE,
        "accepted": base == ACCEPT,
        "hold": None,
        "supersedes": supersedes,
        "recorded_at": fmt(decided_at),
    }
    extensions = gate.get("extensions") or {}
    if extensions:
        record["policy_extensions"] = {
            key: value.get("value") for key, value in extensions.items()
        }
    if _requires_source_signature(gate) and base == ACCEPT:
        if report.get("authority_evidence") != status_evidence.EVIDENCE_STATUS_SOURCE:
            # ACCEPT_EVIDENCE_ONLY is a statement about the bytes and the pinned
            # key. This receiver also asked for the status source's own answer,
            # and the report says the answer came from somewhere else. That is a
            # gap to be closed by the named owner, not a contradiction: HOLD.
            record.update(
                disposition=HOLD,
                accepted=False,
                reliance={
                    "reason": "status_source_signature_required",
                    "detail": (
                        "the receiver policy requires the status source's own signed answer; this "
                        f"report's authority answer rests on {report.get('authority_evidence')!r}"
                    ),
                },
            )
            base = HOLD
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
        key_refused = trust.get("accepted") is False
        issuer_refused = trust.get("issuer_authorized") is False
        if (key_refused or issuer_refused) and base != REFUSE:
            reason = trust.get("reason") if key_refused else trust.get("authority_reason")
            detail = trust.get("detail") if key_refused else trust.get("authority_detail")
            record.update(
                disposition=REFUSE,
                accepted=False,
                reliance={"reason": reason, "detail": detail},
            )
            base = REFUSE

    if base not in (REFUSE, ACCEPT):
        fields, problems = validate_hold(gate.get("hold"), decided_at)
        check = evaluate_condition(fields.get("condition_check"), report)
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
                    "condition_kind": fields.get("condition_kind"),
                    "condition_check": check,
                    "problems": problems,
                    "re_evaluation_required": True,
                },
            )
        else:
            deadline = parse_instant(fields["deadline"])
            # The deadline boundary belongs to expiry, as the revocation boundary
            # belongs to failure: a hold that ends exactly at the decision instant
            # has ended, and must not be read as still open.
            if decided_at >= deadline:
                record.update(
                    disposition=REFUSE,
                    accepted=False,
                    hold={
                        **fields,
                        "state": EXPIRED,
                        "condition_check": check,
                        "problems": [],
                        "re_evaluation_required": True,
                    },
                )
            else:
                record["hold"] = {
                    **fields,
                    "state": OPEN,
                    "condition_check": check,
                    "problems": [],
                    "re_evaluation_required": check.get("satisfied") is True,
                }
    return _seal(record)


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

    The record must name the receiver that made the decision. The signature
    covers the canonical JSON of every member except `attestation`, including
    `record_digest`, so a reader can recompute it. It makes the record
    tamper-evident and attributable to a named receiver; it does not make the
    receiver correct.
    """
    from dilithium_py.ml_dsa import ML_DSA_87

    receiver = record.get("receiver") if isinstance(record.get("receiver"), dict) else {}
    if not _meaningful(receiver.get("id")):
        raise ValueError("an attested decision must name its receiver in receiver.id")
    sealed = dict(record)
    if not sealed.get("record_digest"):
        sealed = _seal(sealed)
    body = {name: value for name, value in sealed.items() if name != "attestation"}
    signature = ML_DSA_87.sign(secret_key, jcs.canonicalize(body))
    signed = dict(sealed)
    signed["attestation"] = {
        "alg": ATTESTATION_ALG,
        "receiver_id": receiver["id"],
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
    receiver = record.get("receiver") if isinstance(record.get("receiver"), dict) else {}
    if not _meaningful(receiver.get("id")):
        return False
    if attestation.get("receiver_id") != receiver["id"]:
        return False
    if record.get("record_digest"):
        if record["record_digest"] != _record_digest(record):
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
