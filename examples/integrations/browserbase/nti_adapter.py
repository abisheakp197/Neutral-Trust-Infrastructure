#!/usr/bin/env python3
"""NTI adapter: normalized browser evidence -> established `nti.receipt.pq/4`.

This module does not implement a receipt format. It validates the normalized
browser evidence, recomputes its digests, checks that the supplied identity and
delegation match the task, and calls `nti_domain.receipts.build`, which calls the
existing `nti_receipt.build_v4` (canonical JSON, Merkle root, ML-DSA-87).

Two different claims are kept apart:

    cryptographic integrity     the bytes match the digests and the signature
    evidence-source authenticity who ran the browser and produced the evidence

The receipt commits to the evidence digest. That proves the evidence bytes are
the bytes the signer signed. It does not prove Browserbase produced them, and
the provenance block is preserved so a receiver can see that the evidence is
synthetic or asserted.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any, Mapping

from nti_conformance.canonical import canonical_bytes, sha256_hex

from nti_domain import receipts

EVIDENCE_SCHEMA = "nti.browser-evidence/1"
IDENTITY_SCHEMA = "example.browserbase.synthetic-identity/1"
DATA_ORIGINS = ("synthetic", "recorded", "browserbase")

REQUIRED_TOP_LEVEL = (
    "schema",
    "evidence_id",
    "synthetic",
    "provenance",
    "session",
    "task",
    "events",
    "content",
    "digests",
    "metadata",
)
REQUIRED_PROVENANCE = (
    "data_origin",
    "synthetic",
    "provider",
    "producer",
    "component",
    "acquisition_method",
    "source_authenticity",
)


class EvidenceError(ValueError):
    """The normalized evidence, identity or delegation cannot be bound."""


@dataclass(frozen=True)
class Digests:
    content_sha256: str
    events_sha256: str
    evidence_sha256: str

    def as_dict(self) -> dict:
        return {
            "content_sha256": self.content_sha256,
            "events_sha256": self.events_sha256,
            "evidence_sha256": self.evidence_sha256,
        }


def _is_hex_digest(value: Any) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(character in "0123456789abcdef" for character in value)
    )


def _timestamp(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return False
    return parsed.tzinfo is not None


def compute_digests(document: Mapping[str, Any]) -> Digests:
    """Recompute the content, events and whole-evidence digests."""
    content = document.get("content")
    events = document.get("events")
    return Digests(
        content_sha256=sha256_hex(canonical_bytes(content)),
        events_sha256=sha256_hex(canonical_bytes(events)),
        evidence_sha256=sha256_hex(canonical_bytes(dict(document))),
    )


def validate_evidence(document: Any) -> Digests:
    """Validate structure and digests. Returns recomputed digests.

    A declared digest that disagrees with the content is a hard error: the
    producer is describing content it did not generate.
    """
    if not isinstance(document, Mapping):
        raise EvidenceError("evidence must be a JSON object")
    missing = [name for name in REQUIRED_TOP_LEVEL if name not in document]
    if missing:
        raise EvidenceError(f"evidence is missing {', '.join(missing)}")
    if document.get("schema") != EVIDENCE_SCHEMA:
        raise EvidenceError(
            f"evidence schema is {document.get('schema')!r}, expected {EVIDENCE_SCHEMA!r}"
        )
    if not isinstance(document.get("evidence_id"), str) or not document["evidence_id"]:
        raise EvidenceError("evidence_id must be a non-empty string")
    if not isinstance(document.get("synthetic"), bool):
        raise EvidenceError("evidence.synthetic must be a boolean")

    provenance = document["provenance"]
    if not isinstance(provenance, Mapping):
        raise EvidenceError("provenance must be an object")
    absent = [name for name in REQUIRED_PROVENANCE if name not in provenance]
    if absent:
        raise EvidenceError(f"provenance is missing {', '.join(absent)}")
    origin = provenance.get("data_origin")
    if origin not in DATA_ORIGINS:
        raise EvidenceError(
            f"provenance.data_origin is {origin!r}, expected one of {list(DATA_ORIGINS)}"
        )
    for name in ("provider", "producer", "component", "acquisition_method", "source_authenticity"):
        if not isinstance(provenance.get(name), str) or not provenance[name]:
            raise EvidenceError(f"provenance.{name} must be a non-empty string")
    if not isinstance(provenance.get("synthetic"), bool):
        raise EvidenceError("provenance.synthetic must be a boolean")
    if provenance["synthetic"] != document["synthetic"]:
        raise EvidenceError("evidence.synthetic and provenance.synthetic disagree")

    synthetic = document["synthetic"] is True
    if origin == "synthetic":
        if not synthetic or provenance["synthetic"] is not True:
            raise EvidenceError("synthetic evidence must set synthetic=true and provenance.synthetic=true")
        if provenance.get("provider") != "none":
            raise EvidenceError(
                "synthetic evidence must name provider 'none'; it cannot claim a provider produced it"
            )
        if provenance.get("browserbase_session") is not False:
            raise EvidenceError("synthetic evidence must set provenance.browserbase_session=false")
        if "browserbase" not in str(provenance.get("provider_statement", "")).lower():
            raise EvidenceError(
                "synthetic evidence must state that it was not produced by Browserbase"
            )
    elif origin == "browserbase" and synthetic:
        raise EvidenceError("provenance.data_origin 'browserbase' cannot also be synthetic")
    elif not synthetic and provenance.get("provider") == "none":
        raise EvidenceError("non-synthetic evidence must name the provider that produced it")

    for name in ("session", "task", "content", "metadata"):
        block = document[name]
        if not isinstance(block, Mapping):
            raise EvidenceError(f"{name} must be an object")
        if synthetic and block.get("synthetic") is not True:
            raise EvidenceError(f"{name} must identify itself as synthetic=true")

    session = document["session"]
    if not isinstance(session.get("session_id"), str) or not session["session_id"]:
        raise EvidenceError("session.session_id must be a non-empty string")

    task = document["task"]
    for name in ("task_id", "operation", "capability_id", "url"):
        if not isinstance(task.get(name), str) or not task[name]:
            raise EvidenceError(f"task.{name} must be a non-empty string")
    if "effect" not in task:
        raise EvidenceError("task.effect is required")

    events = document["events"]
    if not isinstance(events, list) or not events:
        raise EvidenceError("events must be a non-empty list")
    seen: set[int] = set()
    for index, event in enumerate(events):
        if not isinstance(event, Mapping):
            raise EvidenceError(f"events[{index}] must be an object")
        seq = event.get("seq")
        if type(seq) is not int:
            raise EvidenceError(f"events[{index}].seq must be an integer")
        if seq in seen:
            raise EvidenceError(f"events[{index}].seq {seq} is duplicated")
        seen.add(seq)
        if not isinstance(event.get("type"), str) or not event["type"]:
            raise EvidenceError(f"events[{index}].type must be a non-empty string")
        if not _timestamp(event.get("at")):
            raise EvidenceError(f"events[{index}].at must be an RFC 3339 timestamp")
        if not isinstance(event.get("synthetic"), bool):
            raise EvidenceError(f"events[{index}].synthetic must be a boolean")
        if synthetic and event["synthetic"] is not True:
            raise EvidenceError(f"events[{index}] must identify itself as synthetic=true")
    if synthetic and document["metadata"].get("synthetic") is not True:
        raise EvidenceError("metadata must identify itself as synthetic=true")

    declared = document["digests"]
    if not isinstance(declared, Mapping):
        raise EvidenceError("digests must be an object")
    if not _is_hex_digest(declared.get("content_sha256")) or not _is_hex_digest(
        declared.get("events_sha256")
    ):
        raise EvidenceError("digests.content_sha256 and digests.events_sha256 must be sha256 hex")
    digests = compute_digests(document)
    if digests.content_sha256 != declared["content_sha256"]:
        raise EvidenceError(
            "declared content_sha256 does not match the content: "
            f"declared {declared['content_sha256']}, recomputed {digests.content_sha256}"
        )
    if digests.events_sha256 != declared["events_sha256"]:
        raise EvidenceError(
            "declared events_sha256 does not match the events: "
            f"declared {declared['events_sha256']}, recomputed {digests.events_sha256}"
        )
    return digests


def validate_identity(identity: Any) -> dict:
    if not isinstance(identity, Mapping):
        raise EvidenceError("identity must be a JSON object")
    if identity.get("schema") != IDENTITY_SCHEMA:
        raise EvidenceError(
            f"identity schema is {identity.get('schema')!r}, expected {IDENTITY_SCHEMA!r}"
        )
    actor = identity.get("actor")
    operator = identity.get("operator")
    if not isinstance(actor, str) or not actor:
        raise EvidenceError("identity.actor must be a non-empty string")
    if not isinstance(operator, str) or not operator:
        raise EvidenceError("identity.operator must be a non-empty string")
    if not isinstance(identity.get("synthetic"), bool):
        raise EvidenceError("identity.synthetic must be a boolean")
    actor_operator = actor.rsplit("@", 1)[1] if "@" in actor else None
    if actor_operator != operator:
        raise EvidenceError(
            f"identity.actor operator {actor_operator!r} does not match identity.operator {operator!r}"
        )
    return dict(identity)


def _validate_delegation(
    delegation: Any, *, identity: dict, evidence: Mapping[str, Any], effect_digest: str
) -> dict:
    if not isinstance(delegation, Mapping):
        raise EvidenceError("delegation must be a JSON object")
    for name in ("delegation_id", "delegator", "delegate", "scope", "expected_effect", "expected_effect_digest"):
        if name not in delegation:
            raise EvidenceError(f"delegation is missing {name}")
    if delegation.get("delegate") != identity["actor"]:
        raise EvidenceError(
            f"delegation names delegate {delegation.get('delegate')!r}, "
            f"identity is {identity['actor']!r}"
        )
    computed = receipts.digest_of_effect(delegation["expected_effect"])
    if computed != delegation["expected_effect_digest"]:
        raise EvidenceError("delegation expected_effect_digest does not match its expected_effect")
    if delegation["expected_effect_digest"] != effect_digest:
        raise EvidenceError(
            "delegation expected effect does not match the browser task effect: "
            f"delegation {delegation['expected_effect_digest']}, task {effect_digest}"
        )
    scope = delegation["scope"]
    if not isinstance(scope, Mapping):
        raise EvidenceError("delegation.scope must be an object")
    task = evidence["task"]
    if scope.get("contract_id") != task["capability_id"]:
        raise EvidenceError(
            f"delegation contract {scope.get('contract_id')!r} does not match "
            f"task capability {task['capability_id']!r}"
        )
    operations = scope.get("operations")
    if not isinstance(operations, list) or task["operation"] not in operations:
        raise EvidenceError(
            f"task operation {task['operation']!r} is not in delegation operations {operations!r}"
        )
    return dict(delegation)


def build_receipt(
    *,
    evidence: Mapping[str, Any],
    identity: Mapping[str, Any],
    delegation: Mapping[str, Any],
    signing_key,
    receipt_id: str,
    issued_at: str,
    recorded_at: str,
) -> dict:
    """Build one signed `nti.receipt.pq/4` receipt with existing NTI code.

    The receipt's `observed_status.response_digest` is the digest of the whole
    normalized evidence bundle. `diagnostics` preserves the evidence provenance
    and digests inside the signature.
    """
    digests = validate_evidence(evidence)
    identity_document = validate_identity(identity)
    task = evidence["task"]
    effect = task["effect"]
    effect_digest = receipts.digest_of_effect(effect)
    _validate_delegation(
        delegation, identity=identity_document, evidence=evidence, effect_digest=effect_digest
    )

    provenance = dict(evidence["provenance"])
    origin = provenance["data_origin"]
    source_id = f"{origin}:{provenance['producer']}:browser-evidence"
    diagnostics = {
        "evidence": {
            "schema": evidence["schema"],
            "evidence_id": evidence["evidence_id"],
            "digests": digests.as_dict(),
            "provenance": provenance,
            "session_id": evidence["session"]["session_id"],
            "task_id": task["task_id"],
            "event_count": len(evidence["events"]),
        },
        "identity": {
            "actor": identity_document["actor"],
            "operator": identity_document["operator"],
            "synthetic": identity_document["synthetic"],
        },
        "delegation_id": delegation["delegation_id"],
        "authenticity": {
            "source_authenticity": provenance["source_authenticity"],
            "statement": (
                "The signature proves the receipt signing key signed these bytes. "
                "A digest binds the evidence bytes to the receipt; it does not prove "
                "the browser evidence originated from Browserbase or any provider."
            ),
        },
    }

    receipt = receipts.build(
        action=receipts.action(
            actor=identity_document["actor"],
            capability_id=delegation["scope"]["contract_id"],
            capability_token_ref=delegation["delegation_id"],
            effect=effect,
            signer_id=identity_document["operator"],
        ),
        decision="Allow",
        observed_status=receipts.observed_status(
            reported_mode="policy_constant",
            reason_code="executed",
            source_id=source_id,
            response=dict(evidence),
            recorded_at=recorded_at,
        ),
        signing_key=signing_key,
        receipt_id=receipt_id,
        issued_at=issued_at,
        diagnostics=diagnostics,
    )
    return receipt
