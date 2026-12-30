"""What a receipt establishes, dimension by dimension.

A receipt that verifies is a receipt whose bytes are intact and whose signature
is valid. That is all a bare PASS has ever meant here, and it is not the same
claim as "the effect was authorised". This module keeps the two apart, so a
caller can see which claim stands, which is contradicted, and which cannot be
decided from the evidence at hand.

The rule that matters: `authorized_execution` is `established` only when every
dimension it depends on is established. A missing authorizer key, an unknown
revocation time, or an evaluation instant that has to come from an unsigned
field leaves it `not_established`, which is a refusal to claim rather than a
pass.

Two kinds of finding are not policy-dependent and are always failures, because
they are the receipt contradicting itself:

* the authority names an approved effect digest that is not the effect the
  receipt says it acted on;
* the decision is Allow while the receipt's own status evidence, read at a
  known time, says the authority was already gone.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime

from . import grants, revocation_applied
from .canonical import canonical_bytes, sha256_hex

ESTABLISHED = "established"
CONTRADICTED = "contradicted"
NOT_ESTABLISHED = "not_established"
NOT_APPLICABLE = "not_applicable"

DIMENSIONS = (
    "receipt_integrity",
    "signature_validity",
    "signer_identity",
    "authority_validity",
    "authorization_decision",
    "observed_execution_effect",
    "expected_effect_match",
    "evaluation_time_validity",
)

# The five dimensions that read a decision, an observed status or an authority
# object. Revisions 2 and 3 predate all three, so on those revisions the
# questions are never put; on revision 4 and later they are put and a receipt
# that omits the block answers "not established". `signer_identity` is not in
# this group: every revision carries `signing_key_id`, so the comparison is
# available whenever the caller names the key it expects.
DECISION_DIMENSIONS = (
    "authority_validity",
    "authorization_decision",
    "observed_execution_effect",
    "expected_effect_match",
    "evaluation_time_validity",
)

PRE_DECISION_SCHEMAS = ("nti.receipt.pq/2", "nti.receipt.pq/3")

# The rule set a /7 receipt asks: the eight questions above, plus the five that
# need evidence /5 and /6 do not carry. Kept separate rather than appended to
# DIMENSIONS so that a receipt written under /5 keeps the answer it was written
# under.
DIMENSIONS_V7 = (
    "receipt_integrity",
    "signature_validity",
    "signer_identity",
    "authority_validity",
    "capability_validity",
    "delegation_validity",
    "revocation_status",
    "policy_compliance",
    "authorization_decision",
    "expected_effect_match",
    "observed_execution_effect",
    "evaluation_time_validity",
    "receiver_admission",
)

V7_SCHEMAS = ("nti.receipt.pq/7",)

KEYRING_SCHEMA = "nti.keyring/1"
POLICY_SCHEMA = "nti.policy/1"
ADMISSION_SCHEMA = "nti.admission/1"


POLICY_SIGNING = "authority-at-signing"
POLICY_EXECUTION = "authority-at-execution"
POLICY_ACCEPTANCE = "authority-at-acceptance"
POLICY_INSTANT = "authority-at-instant"
POLICIES = (POLICY_SIGNING, POLICY_EXECUTION, POLICY_ACCEPTANCE, POLICY_INSTANT)
# Which member of the evidence each instant policy reads. A policy names a
# source, never a value: a verifier that invents an instant is answering a
# question nobody asked.
INSTANT_SOURCES = {
    POLICY_SIGNING: "issued_at",
    POLICY_EXECUTION: "observed_status.recorded_at",
    POLICY_ACCEPTANCE: "acceptance.accepted_at",
}

AUTHORITY_STATE_SCHEMA = "nti.authority-state/1"

EXECUTED_CODES = ("executed", "active", "ok", "success", "allowed")
REFUSED_CODES = ("denied", "refused", "failed", "error")


@dataclass
class Claim:
    """One dimension: what was asked, what answered, and on what basis."""

    dimension: str
    state: str
    basis: str
    evidence: list[str] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {"state": self.state, "basis": self.basis, "evidence": self.evidence}


@dataclass
class Report:
    claims: dict[str, Claim] = field(default_factory=dict)
    failures: list[str] = field(default_factory=list)
    undecidable: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    instant: str | None = None
    policy: str | None = None
    # Which rule set this report answers under. A /7 receipt asks thirteen
    # questions; a /5 or /6 receipt asks eight, and adding the five that need
    # delegation, policy and admission evidence would silently redefine a
    # revision that is already written down.
    dimensions: tuple[str, ...] = DIMENSIONS
    admission: dict | None = None
    time: dict | None = None
    # The verifier's own record of when it applied a revocation, and the order
    # that record establishes against this report's instant. `None` means no
    # record was supplied: the instant answers the authority's question and not
    # the receiver's ordering question, and the report says so in the basis.
    revocation_application: dict | None = None

    def set(self, dimension: str, state: str, basis: str, evidence: list[str] | None = None) -> None:
        self.claims[dimension] = Claim(dimension, state, basis, evidence or [])

    @property
    def authorized_execution(self) -> str:
        states = [
            self.claims[name].state if name in self.claims else NOT_ESTABLISHED
            for name in self.dimensions
        ]
        if CONTRADICTED in states:
            return CONTRADICTED
        if all(state == ESTABLISHED for state in states):
            return ESTABLISHED
        return NOT_ESTABLISHED

    def as_dict(self) -> dict:
        payload = {
            "authorized_execution": self.authorized_execution,
            "rule_set": list(self.dimensions),
            "policy": self.policy,
            "instant": self.instant,
            "dimensions": {name: claim.as_dict() for name, claim in self.claims.items()},
        }
        if self.admission is not None:
            payload["admission"] = self.admission
        if self.time is not None:
            payload["time"] = self.time
        if self.revocation_application is not None:
            payload["revocation_application"] = self.revocation_application
        return payload


def comparison_status(receipt: dict, expected_payload_hash: str | None) -> tuple[str, str]:
    """Whether the receipt's effect was compared with an authoriser-bound reference.

    This is the machine-readable companion to the text warning. It is deliberately
    separate from the verdict: a receipt can be intact and attributable while the
    comparison that would establish authorised execution never happened.
    """
    action = receipt.get("action") if isinstance(receipt.get("action"), dict) else {}
    payload = action.get("payload_hash")
    authority = receipt.get("authority") if isinstance(receipt.get("authority"), dict) else {}
    approved = authority.get("approved_effect_digest")
    if not isinstance(payload, str) or not payload:
        return "skipped", "the receipt carries no action.payload_hash, so no effect can be compared"

    if expected_payload_hash is not None:
        expected = (
            expected_payload_hash[7:]
            if isinstance(expected_payload_hash, str) and expected_payload_hash.startswith("sha256:")
            else expected_payload_hash
        )
        if expected == payload:
            return "matched", "the caller's authoriser-bound effect digest equals action.payload_hash"
        return "failed", f"the caller authorised {expected!r}, but action.payload_hash is {payload!r}"

    if isinstance(approved, str) and approved:
        if approved == payload:
            return "matched", "authority.approved_effect_digest equals action.payload_hash"
        return "failed", (
            f"authority.approved_effect_digest is {approved!r}, but action.payload_hash is {payload!r}"
        )

    return "skipped", (
        "no authoriser-bound effect digest was supplied and the receipt carries no authority object"
    )


def parse_instant(value) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None else None


def _label(reason) -> str:
    """The status label as a sentence can use it: absent is not the string None."""
    return "no reason_code" if reason is None else f"reason_code={reason!r}"


def _fmt(moment: datetime | None) -> str:
    return moment.isoformat().replace("+00:00", "Z") if moment else "unknown"


def resolve_instant(receipt: dict, policy: str | None, explicit: str | None) -> tuple[datetime | None, str]:
    """The instant authority is evaluated at, and where that instant came from.

    Only a signed field may serve as the instant. An acceptance time that the
    receipt does not carry is not "now" and not the issuance time: it is
    missing, and the caller gets a reason rather than a guess.
    """
    if explicit is not None:
        parsed = parse_instant(explicit)
        if parsed is None:
            return None, f"--evaluate-at {explicit!r} is not an RFC 3339 instant with an offset"
        return parsed, "--evaluate-at"
    if policy in (None, POLICY_SIGNING):
        return parse_instant(receipt.get("issued_at")), "receipt.issued_at"
    if policy == POLICY_EXECUTION:
        status = receipt.get("observed_status") or receipt.get("receiver_observation") or {}
        moment = parse_instant(status.get("recorded_at")) if isinstance(status, dict) else None
        if moment is None:
            return None, "observed_status.recorded_at is absent, so the execution instant is unknown"
        return moment, "observed_status.recorded_at"
    if policy == POLICY_ACCEPTANCE:
        acceptance = receipt.get("acceptance")
        moment = parse_instant(acceptance.get("accepted_at")) if isinstance(acceptance, dict) else None
        if moment is None:
            return None, (
                "the policy evaluates at acceptance but the receipt carries no signed acceptance "
                "record, so the instant the order bound cannot be read from the evidence"
            )
        return moment, "acceptance.accepted_at"
    return None, f"policy {policy!r} needs an explicit instant: pass --evaluate-at"


def _status_consistency(report: Report, receipt: dict, instant: datetime | None) -> None:
    """Decision against the status evidence in the same signed receipt."""
    decision = receipt.get("decision")
    status = receipt.get("observed_status") or receipt.get("receiver_observation") or {}
    if not isinstance(status, dict) or not status:
        report.set(
            "authorization_decision",
            NOT_ESTABLISHED,
            "the receipt carries no status block, so the decision cannot be compared with the "
            "status it claims to answer",
        )
        return
    reason = status.get("reason_code")
    revoked_at = parse_instant(status.get("revoked_at"))
    issued = parse_instant(receipt.get("issued_at"))

    if decision == "Allow":
        # The effective revocation time decides this, not the label beside it.
        # An answer that carries a revocation timestamp says the authority was
        # gone from that instant whether it calls itself "revoked", "executed" or
        # nothing at all, so the comparison runs before any reason_code branch.
        if revoked_at is not None and issued is not None and revoked_at <= issued:
            report.set(
                "authorization_decision",
                CONTRADICTED,
                "decision is Allow, but the status evidence says the authority was revoked no "
                "later than the receipt was issued",
                [
                    f"reason_code={reason}",
                    f"revoked_at={_fmt(revoked_at)}",
                    f"issued_at={_fmt(issued)}",
                ],
            )
            report.failures.append(
                f"the status records the authority revoked at {_fmt(revoked_at)}, at or before the "
                f"receipt's own issued_at {_fmt(issued)} ({_label(reason)}): a decision that "
                "allowed the action cannot rest on a live authority, whatever the label says"
            )
            return
        if reason == "revoked":
            if revoked_at is None:
                report.set(
                    "authorization_decision",
                    NOT_ESTABLISHED,
                    "decision is Allow while the status says the authority was gone, and no "
                    "revocation time is recorded: whether the withdrawal preceded the decision "
                    "cannot be told from this receipt",
                    [f"reason_code={reason}", "revoked_at=null"],
                )
                report.undecidable.append(
                    "decision Allow with reason_code revoked and no revoked_at: the ordering of the "
                    "withdrawal against the decision is unknown"
                )
                return
            report.set(
                "authorization_decision",
                ESTABLISHED,
                "decision is Allow and the revocation recorded in the status took effect after the "
                "decision, so the authority was live when the decision was made",
                [f"revoked_at={_fmt(revoked_at)}", f"issued_at={_fmt(issued)}"],
            )
            report.notes.append(
                f"authority was revoked at {_fmt(revoked_at)}, after this receipt was issued at "
                f"{_fmt(issued)}: the decision stands for the instant it was taken"
            )
            return
        if reason in REFUSED_CODES:
            report.set(
                "authorization_decision",
                NOT_ESTABLISHED,
                f"decision is Allow while the status records {reason!r}: the two records do not "
                "describe the same outcome, and neither is contradicted by the other",
                [f"reason_code={reason}"],
            )
            return
        if revoked_at is not None:
            report.set(
                "authorization_decision",
                ESTABLISHED,
                "decision is Allow and the only revocation timestamp in the status follows the "
                "decision, so the authority was live when it was taken",
                [f"reason_code={reason}", f"revoked_at={_fmt(revoked_at)}", f"issued_at={_fmt(issued)}"],
            )
            report.notes.append(
                f"status carries {_label(reason)} and a revocation at {_fmt(revoked_at)}, after "
                f"issue at {_fmt(issued)}: the decision stands for the instant it was taken"
            )
            return
        if reason in EXECUTED_CODES:
            report.set(
                "authorization_decision",
                ESTABLISHED,
                "decision is Allow and the status records that the action was permitted",
                [f"reason_code={reason}"],
            )
            return
        if reason is None:
            # The WIMSE observation does not require a reason_code, so an absent
            # label is not a malformed receipt -- but it is also not an answer.
            # Reading the silence as agreement would be "no contrary evidence,
            # therefore PASS" at the dimension level, where nothing was claimed.
            report.set(
                "authorization_decision",
                NOT_ESTABLISHED,
                "decision is Allow and the status records no reason_code: an answer that names no "
                "outcome does not establish that the authority was live at the instant",
                ["reason_code=null"],
            )
            return
        report.set(
            "authorization_decision",
            NOT_ESTABLISHED,
            f"decision is Allow with an unrecognised reason_code {reason!r}: this receiver cannot "
            "tell whether that label claims execution, withdrawal or neither",
            [f"reason_code={reason}"],
        )
        return

    report.set(
        "authorization_decision",
        NOT_ESTABLISHED,
        f"decision is {decision!r}: this receipt records a refusal, not an authorisation",
        [f"reason_code={reason}"],
    )


def _expected_effect(report: Report, receipt: dict, expected_payload_hash: str | None) -> None:
    action = receipt.get("action") if isinstance(receipt.get("action"), dict) else {}
    authority = receipt.get("authority") if isinstance(receipt.get("authority"), dict) else None
    payload = action.get("payload_hash")
    approved = authority.get("approved_effect_digest") if authority else None

    if not payload:
        report.set(
            "expected_effect_match",
            NOT_ESTABLISHED,
            "the receipt carries no action.payload_hash, so no expected effect can be compared",
        )
        return
    if not authority:
        report.set(
            "expected_effect_match",
            NOT_ESTABLISHED,
            "the receipt carries no authority object, so nothing authoriser-bound names the effect "
            "that was approved",
            [f"action.payload_hash={payload}"],
        )
        return
    if not approved:
        report.set(
            "expected_effect_match",
            NOT_ESTABLISHED,
            "the authority names no approved effect digest",
        )
        return
    if approved != payload:
        report.set(
            "expected_effect_match",
            CONTRADICTED,
            "the authority approved one effect and the receipt says it acted on another",
            [f"approved_effect_digest={approved}", f"action.payload_hash={payload}"],
        )
        report.failures.append(
            f"authority.approved_effect_digest is {approved}, but action.payload_hash is {payload}: "
            "the receipt commits to an effect the authority did not approve"
        )
        return
    if expected_payload_hash is not None:
        supplied = expected_payload_hash[7:] if expected_payload_hash.startswith("sha256:") else expected_payload_hash
        if supplied != payload:
            report.set(
                "expected_effect_match",
                CONTRADICTED,
                "the authority-bound effect matches the receipt, but not the effect the caller authorised",
                [f"caller={supplied}", f"payload_hash={payload}"],
            )
            report.failures.append(
                f"the caller authorised effect {supplied}, the receipt acted on {payload}: the "
                "authority was bound to a different effect"
            )
            return
    report.set(
        "expected_effect_match",
        ESTABLISHED,
        "the effect the receipt says it acted on is the effect the authority approved",
        [f"approved_effect_digest={approved}"],
    )


def _authority_validity(
    report: Report,
    receipt: dict,
    instant: datetime | None,
    authorizer_key: bytes | None,
    verifier,
) -> None:
    authority = receipt.get("authority")
    if not isinstance(authority, dict):
        report.set(
            "authority_validity",
            NOT_ESTABLISHED,
            "the receipt carries no authority object: nothing states who authorised the effect",
        )
        return

    named = sha256_hex(
        canonical_bytes(
            {key: value for key, value in authority.items() if key not in ("signature", "authorization_id")}
        )
    )
    if authority.get("authorization_id") != "sha256:" + named:
        report.set(
            "authority_validity",
            CONTRADICTED,
            "the authority identifier does not match the authority content",
            [f"authorization_id={authority.get('authorization_id')}", f"recomputed=sha256:{named}"],
        )
        return

    signature = authority.get("signature") if isinstance(authority.get("signature"), dict) else {}
    # The window check below can overwrite this claim with a contradiction. The
    # window is read from the same block, so a contradiction there is a local
    # finding that needs no key -- but a reader must be told the signature was
    # never put to a key, or they will read "contradicted" as "checked twice".
    signature_checked = authorizer_key is not None
    unchecked = "" if signature_checked else "; the grant's own signature was never checked, because no key was supplied for it"
    if authorizer_key is None:
        report.set(
            "authority_validity",
            NOT_ESTABLISHED,
            "no public key was supplied for the authority's signer, so the authority's own signature "
            "was not checked",
            [f"authorizer_key_id={authority.get('authorizer_key_id')}"],
        )
    else:
        body = canonical_bytes(
            {key: value for key, value in authority.items() if key != "signature"}
        )
        if not verifier(signature.get("alg"), authorizer_key, signature.get("value") or "", body):
            report.set(
                "authority_validity",
                CONTRADICTED,
                "the authority's signature does not verify under the supplied key",
                [f"alg={signature.get('alg')}"],
            )
            return
        report.set(
            "authority_validity",
            ESTABLISHED if instant is not None else NOT_ESTABLISHED,
            "the authority's signature verifies under the supplied key"
            + ("" if instant is not None else ", but no evaluation instant was available to check its window"),
            [f"authorizer_key_id={authority.get('authorizer_key_id')}"],
        )

    if instant is None:
        return
    authorized_at = parse_instant(authority.get("authorized_at"))
    expires_at = parse_instant(authority.get("expires_at"))
    if authorized_at is None or expires_at is None:
        report.claims["authority_validity"] = Claim(
            "authority_validity",
            NOT_ESTABLISHED,
            "the authority carries no readable validity window",
        )
        report.undecidable.append("authority authorized_at/expires_at is not a readable RFC 3339 instant")
        return
    if instant < authorized_at:
        report.claims["authority_validity"] = Claim(
            "authority_validity",
            CONTRADICTED,
            "the authority did not exist yet at the instant it is evaluated at" + unchecked,
            [f"authorized_at={_fmt(authorized_at)}", f"instant={_fmt(instant)}"],
        )
        report.failures.append(
            f"authority was granted at {_fmt(authorized_at)}, after the evaluation instant {_fmt(instant)}"
        )
        return
    if instant > expires_at:
        report.claims["authority_validity"] = Claim(
            "authority_validity",
            CONTRADICTED,
            "the authority had expired before the instant it is evaluated at" + unchecked,
            [f"expires_at={_fmt(expires_at)}", f"instant={_fmt(instant)}"],
        )
        report.failures.append(
            f"authority expired at {_fmt(expires_at)}, before the evaluation instant {_fmt(instant)}"
        )
        return
    if report.claims["authority_validity"].state == ESTABLISHED:
        report.claims["authority_validity"].evidence.append(
            f"window {_fmt(authorized_at)}..{_fmt(expires_at)} contains {_fmt(instant)}"
        )


def note_application(report: Report, application, instant: datetime | None, order: str) -> None:
    """Record the verifier's own ordering evidence on the report.

    A reader needs to see which record produced the order and which instant it
    was read against, so a later reviewer can reproduce the decision instead of
    trusting the summary.
    """
    if application is None:
        return
    block = application.as_dict()
    block["order"] = order
    block["instant"] = _fmt(instant) if instant else None
    report.revocation_application = block


def _evaluation_time(
    report: Report,
    receipt: dict,
    instant: datetime | None,
    source: str,
    state,
    application=None,
    *,
    verify=None,
    decision_commit=None,
    decision_problem=None,
    verifier_membership=None,
    verifier_checkpoint=None,
    verifier_keys=None,
    require_verifier_ordering: bool = False,
) -> None:
    if instant is None:
        report.set("evaluation_time_validity", NOT_ESTABLISHED, source)
        report.undecidable.append(source)
        return
    status = receipt.get("observed_status") or {}
    if state is None and not status:
        report.set(
            "evaluation_time_validity",
            NOT_ESTABLISHED,
            "the receipt carries no status block and no signed authority-state snapshot was "
            "supplied, so whether the authority was live at the instant is not answered",
            [f"instant={_fmt(instant)}"],
        )
        return
    revoked_at = state.revoked_at if state is not None else (
        parse_instant(status.get("revoked_at")) if isinstance(status, dict) else None
    )
    basis_source = "signed authority-state snapshot" if state is not None else "the receipt's own status field"
    if state is None and isinstance(status, dict) and status.get("reason_code") == "revoked":
        report.set(
            "evaluation_time_validity",
            NOT_ESTABLISHED,
            "the revocation time is only in the receipt's own status field, which the issuer writes; "
            "no independently signed authority-state evidence was supplied",
            [f"instant={_fmt(instant)}"],
        )
        return
    # A withdrawal is ordered against this verifier's own state, never against
    # the authority's claim about when it took effect. Without a signed
    # application record the order is not established, and the dimension says
    # that instead of failing a decision on somebody else's clock.
    verdict, basis, evidence, reason, order = revocation_applied.conclude(
        revoked_at,
        instant,
        application,
        basis_source,
        decision_commit=decision_commit,
        decision_problem=decision_problem,
        membership=verifier_membership,
        verify=verify,
        keys=verifier_keys,
        checkpoint=verifier_checkpoint,
        require_position=require_verifier_ordering,
    )
    note_application(report, application, instant, order)
    report.set("evaluation_time_validity", verdict, basis, evidence)
    if verdict == CONTRADICTED:
        report.failures.append(
            f"the revocation recorded at {_fmt(revoked_at)} had been applied by this verifier at or "
            f"before the evaluation instant {_fmt(instant)}"
        )
    elif verdict == NOT_ESTABLISHED and reason:
        report.undecidable.append(f"{reason}: {basis}")


def _observed_effect(report: Report, receipt: dict) -> None:
    status = receipt.get("observed_status") or receipt.get("receiver_observation") or {}
    if not isinstance(status, dict) or not status:
        report.set("observed_execution_effect", NOT_ESTABLISHED, "no status block records an observed effect")
        return
    reason = status.get("reason_code")
    digest = status.get("response_digest")
    if reason in REFUSED_CODES:
        report.set(
            "observed_execution_effect",
            NOT_ESTABLISHED,
            f"the status records {reason!r}: the effect was not reported as executed",
            [f"reason_code={reason}"],
        )
        return
    if not digest:
        report.set(
            "observed_execution_effect",
            NOT_ESTABLISHED,
            "the status block carries no response_digest, so the observed effect is not bound",
        )
        return
    report.set(
        "observed_execution_effect",
        ESTABLISHED,
        "the status block records an executed effect and binds it by digest",
        [f"reason_code={reason}", f"response_digest={digest}"],
    )


def evaluate(
    receipt: dict,
    *,
    integrity: str,
    authority_verdict: str,
    signature_verdict: str | None = None,
    policy: str | None = None,
    evaluate_at: str | None = None,
    authority_state=None,
    authorizer_key: bytes | None = None,
    verifier=None,
    signer_key_id: str | None = None,
    expected_payload_hash: str | None = None,
    keys: dict[str, bytes] | None = None,
    admission_policy: dict | None = None,
    policy_document: dict | None = None,
    max_depth: int = 0,
    identities: dict[str, str] | None = None,
    publication: dict | None = None,
    publication_key: bytes | None = None,
    publication_log_id: str | None = None,
    require_append_only: bool = False,
    publication_error: str | None = None,
    revocation_application=None,
    decision_commit=None,
    decision_problem=None,
    verifier_membership=None,
    verifier_checkpoint=None,
    verifier_keys=None,
    require_verifier_ordering=False,
) -> Report:
    """Fill in every dimension, then let the caller decide what to do with it.

    `revocation_application` is this verifier's own signed record of when it
    applied a revocation (`nti.revocation.application/1`). It orders the
    verifier's decision against the revocation; it never changes what the
    evidence says about itself.
    """
    report = Report(policy=policy)
    signature = receipt.get("signature") if isinstance(receipt.get("signature"), dict) else {}
    report.set(
        "receipt_integrity",
        ESTABLISHED if integrity == "PASS" else (CONTRADICTED if integrity == "FAIL" else NOT_ESTABLISHED),
        f"integrity layer answered {integrity}",
    )
    # Three outcomes, not two. A receipt can fail integrity for reasons that
    # leave its signature untouched (a wrong profile label, a stale merkle root,
    # a missing member), and it can fail before the signature is ever examined.
    # Calling either of those a valid signature, or a contradicted one, states
    # something the evidence does not say, and each sends a reader looking for
    # the wrong repair.
    if signature_verdict is None:
        report.set(
            "signature_validity",
            NOT_ESTABLISHED,
            "the signature was not checked: an earlier rule refused the receipt first, so the "
            "bytes were never put to the key",
            [f"alg={signature.get('alg')}", f"integrity={integrity}"],
        )
    else:
        report.set(
            "signature_validity",
            ESTABLISHED if signature_verdict == "PASS" else (
                CONTRADICTED if signature_verdict == "FAIL" else NOT_ESTABLISHED
            ),
            f"signature layer answered {signature_verdict} under alg {signature.get('alg')!r}"
            + ("" if signature_verdict == integrity else f"; the integrity layer answered {integrity}"),
            [f"alg={signature.get('alg')}"],
        )
    if signer_key_id is not None:
        actual = signature.get("key_id") or receipt.get("signing_key_id")
        if actual == signer_key_id:
            report.set("signer_identity", ESTABLISHED, "the signing key is the one the caller expected",
                       [f"key_id={actual}"])
        else:
            report.set("signer_identity", CONTRADICTED, "the signing key is not the one the caller expected",
                       [f"expected={signer_key_id}", f"actual={actual}"])
            report.failures.append(f"signing key id is {actual}, caller expected {signer_key_id}")
    else:
        report.set(
            "signer_identity",
            NOT_ESTABLISHED,
            "no expected signer key id was supplied, and the receipt's own key id is a claim by the "
            "signer rather than an identity binding",
        )

    schema = receipt.get("schema")
    if schema in V7_SCHEMAS:
        from .authorization_v7 import evaluate_v7

        return evaluate_v7(
            report,
            receipt,
            policy=policy,
            evaluate_at=evaluate_at,
            authority_state=authority_state,
            keys=keys,
            verifier=verifier,
            expected_payload_hash=expected_payload_hash,
            admission_policy=admission_policy,
            policy_document=policy_document,
            max_depth=max_depth,
            identities=identities,
            publication=publication,
            publication_key=publication_key,
            publication_log_id=publication_log_id,
            require_append_only=require_append_only,
            publication_error=publication_error,
            revocation_application=revocation_application,
            decision_commit=decision_commit,
            decision_problem=decision_problem,
            verifier_membership=verifier_membership,
            verifier_checkpoint=verifier_checkpoint,
            verifier_keys=verifier_keys,
            require_verifier_ordering=require_verifier_ordering,
        )
    if schema in PRE_DECISION_SCHEMAS:
        # These revisions carry no decision, no observed status and no authority
        # object, so the five dimensions that read one are questions their rule
        # set never asks. That is not the same as a revision 4 receipt that omits
        # the block: there the schema does ask, and the answer is not_established,
        # which each dimension below states for itself.
        for name in DECISION_DIMENSIONS:
            if name not in report.claims:
                report.set(
                    name,
                    NOT_APPLICABLE,
                    f"schema {schema!r} predates the decision, status and authority shape this "
                    "dimension reads, so the dimension is not part of its rule set",
                )
        return report

    instant, source = resolve_instant(receipt, policy, evaluate_at)
    report.instant = _fmt(instant) if instant else None
    # `/5` and `/6` read one statement. Ordering several is a rule those
    # revisions do not state, so a receiver that hands several over gets a gap
    # rather than a verifier picking one and calling it the answer.
    if isinstance(authority_state, (list, tuple)):
        if len(authority_state) == 1:
            authority_state = authority_state[0]
        else:
            report.undecidable.append(
                f"{len(authority_state)} authority-state statements were supplied and schema "
                f"{schema!r} states no rule for ordering them; nti.receipt.pq/7 does"
            )
            authority_state = None
    _status_consistency(report, receipt, instant)
    _expected_effect(report, receipt, expected_payload_hash)
    if verifier is None:
        _authority_validity(report, receipt, instant, None, lambda *_: False)
    else:
        _authority_validity(report, receipt, instant, authorizer_key, verifier)
    _evaluation_time(
        report,
        receipt,
        instant,
        source,
        authority_state,
        revocation_application,
        verify=verifier,
        decision_commit=decision_commit,
        decision_problem=decision_problem,
        verifier_membership=verifier_membership,
        verifier_checkpoint=verifier_checkpoint,
        verifier_keys=verifier_keys,
        require_verifier_ordering=require_verifier_ordering,
    )
    _observed_effect(report, receipt)
    return report


@dataclass
class AuthorityState:
    """A signed statement about an authority's window and revocation.

    This is the evidence the evaluation-instant question needs. A receipt's own
    `observed_status.revoked_at` is written by the party whose decision is under
    examination, so it can answer "what did the gate say" but not "what was
    true". A snapshot signed by the authority's key answers the second, and it
    is only accepted when its signature verifies under a key the caller
    supplies.
    """

    document: dict
    authorized_at: datetime | None
    expires_at: datetime | None
    revoked_at: datetime | None
    issued_at: datetime | None
    authorizer_id: str | None
    verified: bool
    why: str
    # Which key signed it. Without this, "a statement about this grant" cannot be
    # distinguished from "a statement signed by anyone the receiver happens to
    # hold a key for".
    signer_key_id: str | None = None
    # When this statement stops being a description of the present. A statement
    # that leaves the grant live at the instant must carry this field; an
    # absent next_update is not a freshness claim. A statement recording a
    # revocation at or before the instant may omit it.
    next_update: datetime | None = None
    # Where the bytes came from. This is provenance for the receiver's record,
    # not part of the signed statement and never part of the trust decision.
    source: str | None = None


def load_authority_state_document(
    document: dict,
    verifier,
    public_key: bytes | None,
    keys: dict | None = None,
    *,
    source: str | None = None,
) -> AuthorityState:
    """Check a parsed authority-state document. Never raises on a bad one."""
    if not isinstance(document, dict):
        return AuthorityState(
            {}, None, None, None, None, None, False, "authority state is not an object", source=source
        )
    if document.get("schema") != AUTHORITY_STATE_SCHEMA:
        return AuthorityState(
            document, None, None, None, None, document.get("authorizer_id"), False,
            f"authority state declares schema {document.get('schema')!r}, expected {AUTHORITY_STATE_SCHEMA}",
            source=source,
        )
    state = AuthorityState(
        document=document,
        authorized_at=parse_instant(document.get("authorized_at")),
        expires_at=parse_instant(document.get("expires_at")),
        revoked_at=parse_instant(document.get("revoked_at")),
        issued_at=parse_instant(document.get("issued_at")),
        authorizer_id=document.get("authorizer_id"),
        verified=False,
        why="",
        signer_key_id=document.get("signature", {}).get("key_id")
        if isinstance(document.get("signature"), dict)
        else None,
        next_update=parse_instant(document.get("next_update")),
        source=source,
    )
    signature = document.get("signature") if isinstance(document.get("signature"), dict) else {}
    if public_key is None and keys:
        named = signature.get("key_id")
        public_key = keys.get(named) if isinstance(named, str) else None
    if public_key is None:
        state.why = "no key was supplied for the authority state's signer, so it is unverified"
        return state
    body = canonical_bytes({key: value for key, value in document.items() if key != "signature"})
    if verifier(signature.get("alg"), public_key, signature.get("value") or "", body):
        state.verified = True
        state.why = "signature verifies under the supplied key"
    else:
        state.why = "signature does not verify under the supplied key"
    return state


def load_authority_state(path, verifier, public_key: bytes | None, keys: dict | None = None) -> AuthorityState:
    """Read and check a snapshot from a file. Never raises on a bad one."""
    import json
    from pathlib import Path

    document = json.loads(Path(path).read_text(encoding="utf-8"))
    return load_authority_state_document(document, verifier, public_key, keys, source=str(path))
