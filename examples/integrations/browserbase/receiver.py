#!/usr/bin/env python3
"""Independent receiver: verify an exported bundle with existing NTI checks.

    python receiver.py \
        --bundle run/producer/bundle.json \
        --policy run/receiver/policy.json \
        --replay-state run/receiver/replay.json \
        --now-ms 1766400000000

The receiver does not import the producer's adapter or synthetic producer, and
it does not read the producer's directory. It takes the exported bundle, this
receiver's own policy (trust anchors and expected identity/effect), and its own
replay memory. Receipt and delegation verification run through
`nti_domain.verify`, which calls the independent `nti-conformance` verifier.

The receiver adds layers for things NTI's generic verifier cannot know:

    identity              receipt actor/operator equals what this receiver expects
    evidence              supplied browser evidence hashes to the receipt's digest
    receiver_policy       capability, operation and effect equal this receiver's own
    authority_revocation  the delegated authority is not withdrawn by this receiver

A missing evidence attachment is INCONCLUSIVE (HOLD). It is never turned into
PASS. The report separates `synthetic`, `asserted` and `independently_verified`
items, and states what a PASS does not establish.
"""
from __future__ import annotations

import argparse
import json
import sys
import tempfile
from pathlib import Path
from typing import Any, Mapping

from nti_conformance.canonical import canonical_bytes, sha256_hex

from nti_domain import delegation, receipts, replay, transport, trust, verify

HERE = Path(__file__).resolve().parent
POLICY_SCHEMA = "nti.browserbase.receiver-policy/1"
RECEIVER_REPORT_SCHEMA = "nti.browserbase.receiver-verdict/1"
EVIDENCE_SCHEMA = "nti.browser-evidence/1"

ACCEPT_EVIDENCE_ONLY = "ACCEPT_EVIDENCE_ONLY"
HOLD = "HOLD"
REFUSE = "REFUSE"
EXIT_UNREADABLE = 65
EXIT_USAGE = 64

WHAT_A_PASS_ESTABLISHES = (
    "the receipt bytes are intact and the ML-DSA-87 signature verifies under the receiver-pinned key",
    "an issuer accepted by the receiver signed the receipt",
    "the receipt commits to the effect digest the receiver itself expected",
    "a signed delegation binds the receipt to the delegation id, contract, effect and actor",
    "the delegation is signed by a receiver-accepted delegator and covers the operation, effect and verification instant",
    "a receiver-accepted approver signed an authorisation for this exact principal, contract, effect and window",
    "the supplied browser evidence hashes to the digest committed inside the signed receipt",
    "the receipt actor and operator match the receiver policy, and the authority is not revoked by that policy",
    "the receiver has not already accepted this receipt",
)
WHAT_A_PASS_DOES_NOT_ESTABLISH = (
    "that Browserbase produced the browser evidence, or that any Browserbase session existed",
    "that the synthetic browser events describe a real browser run or a real page",
    "that the page content is true, complete, lawful or of good quality",
    "that the receipt signer's identity was verified beyond the receiver's pinned trust store",
    "that a digest or signature proves evidence-source authenticity",
    "that the execution effect was independently observed by a party other than the producer",
)


class ReceiverInputError(ValueError):
    """The exported bundle or receiver policy cannot be read or trusted."""


def load_policy(path: str | Path) -> dict:
    try:
        policy = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ReceiverInputError(f"receiver policy {path} is not readable JSON: {exc}") from exc
    if not isinstance(policy, dict) or policy.get("schema") != POLICY_SCHEMA:
        raise ReceiverInputError(f"receiver policy must declare schema {POLICY_SCHEMA!r}")
    for name in ("policy_id", "trust_store", "expected_identity", "expected_effect", "expected_capability_id"):
        if name not in policy:
            raise ReceiverInputError(f"receiver policy is missing {name}")
    try:
        trust.validate(policy["trust_store"])
    except trust.TrustStoreError as exc:
        raise ReceiverInputError(f"receiver policy trust store is invalid: {exc}") from exc
    return policy


def _evidence_layer(receipt: dict, evidence: Any, require_provenance: bool = True) -> verify.Layer:
    status = receipt.get("observed_status") if isinstance(receipt.get("observed_status"), dict) else {}
    committed = status.get("response_digest")
    if evidence is None:
        return verify.Layer(
            "evidence",
            verify.INCONCLUSIVE,
            [
                "evidence_missing: the bundle carries no browser evidence, so the digest committed "
                "by the receipt cannot be matched to content. Missing evidence is not established "
                "execution (NOT_EVALUABLE)"
            ],
            {"status": "missing", "committed_digest": committed},
        )
    if not isinstance(evidence, Mapping):
        return verify.Layer(
            "evidence",
            verify.INCONCLUSIVE,
            ["evidence_malformed: the observation attachment is not a JSON object"],
            {"status": "malformed"},
        )
    if not isinstance(committed, str) or len(committed) != 64:
        return verify.Layer(
            "evidence",
            verify.INCONCLUSIVE,
            ["evidence_unbound: the receipt carries no observed_status.response_digest"],
            {"status": "unbound"},
        )
    computed = receipts.digest_of_effect(dict(evidence))
    if computed != committed:
        return verify.Layer(
            "evidence",
            verify.FAIL,
            [
                f"evidence_modified: recomputed evidence digest {computed} does not equal the digest "
                f"{committed} committed by the signed receipt"
            ],
            {"status": "modified", "computed_digest": computed, "committed_digest": committed},
        )

    failures: list[str] = []
    unknowns: list[str] = []
    if evidence.get("schema") != EVIDENCE_SCHEMA:
        failures.append(
            f"evidence_schema: evidence schema is {evidence.get('schema')!r}, expected {EVIDENCE_SCHEMA!r}"
        )
    provenance = evidence.get("provenance")
    if not isinstance(provenance, Mapping):
        if require_provenance:
            unknowns.append("evidence_provenance_missing: the evidence declares no provenance block")
        provenance = {}
    else:
        for name in ("data_origin", "synthetic", "provider", "producer", "source_authenticity"):
            if name not in provenance:
                unknowns.append(f"evidence_provenance_missing: provenance lacks {name}")

    content = evidence.get("content")
    events = evidence.get("events")
    declared = evidence.get("digests") if isinstance(evidence.get("digests"), Mapping) else {}
    content_digest = sha256_hex(canonical_bytes(content))
    events_digest = sha256_hex(canonical_bytes(events))
    if declared.get("content_sha256") != content_digest:
        failures.append(
            "content_digest_mismatch: declared content digest does not match the supplied content"
        )
    if declared.get("events_sha256") != events_digest:
        failures.append(
            "events_digest_mismatch: declared events digest does not match the supplied events"
        )

    if provenance.get("data_origin") == "synthetic":
        if evidence.get("synthetic") is not True or provenance.get("synthetic") is not True:
            failures.append("synthetic_label_inconsistent: synthetic provenance but synthetic is not true")
        if provenance.get("provider") != "none":
            failures.append("synthetic_provider_claim: synthetic evidence must name provider 'none'")
        for name in ("session", "task", "content", "metadata"):
            block = evidence.get(name)
            if not isinstance(block, Mapping) or block.get("synthetic") is not True:
                failures.append(f"synthetic_label_missing: {name} is not marked synthetic=true")
        if isinstance(events, list):
            for index, event in enumerate(events):
                if not isinstance(event, Mapping) or event.get("synthetic") is not True:
                    failures.append(f"synthetic_label_missing: events[{index}] is not marked synthetic=true")

    diagnostics = receipt.get("diagnostics")
    if isinstance(diagnostics, Mapping):
        evidence_diag = diagnostics.get("evidence")
        if isinstance(evidence_diag, Mapping):
            digests = evidence_diag.get("digests") if isinstance(evidence_diag.get("digests"), Mapping) else {}
            if digests.get("evidence_sha256") and digests["evidence_sha256"] != committed:
                failures.append(
                    "receipt_diagnostics_mismatch: signed diagnostics evidence digest differs from the committed digest"
                )
            signed_provenance = evidence_diag.get("provenance")
            if isinstance(signed_provenance, Mapping) and provenance and dict(signed_provenance) != dict(provenance):
                failures.append(
                    "receipt_diagnostics_mismatch: signed diagnostics provenance differs from the supplied evidence provenance"
                )

    verdict = verify.FAIL if failures else (verify.INCONCLUSIVE if unknowns else verify.PASS)
    return verify.Layer(
        "evidence",
        verdict,
        failures + unknowns,
        {
            "status": "verified" if verdict == verify.PASS else ("failed" if verdict == verify.FAIL else "incomplete"),
            "evidence_digest": computed,
            "content_digest": content_digest,
            "events_digest": events_digest,
            "data_origin": provenance.get("data_origin"),
            "synthetic": provenance.get("synthetic"),
            "provider": provenance.get("provider"),
            "source_authenticity": provenance.get("source_authenticity"),
        },
    )


def _identity_layer(receipt: dict, policy: dict) -> verify.Layer:
    expected = policy.get("expected_identity")
    action = receipt.get("action") if isinstance(receipt.get("action"), dict) else {}
    actor = action.get("actor")
    signer = receipt.get("signer_id") or action.get("signer_id")
    if not isinstance(expected, Mapping) or not expected.get("actor"):
        return verify.Layer(
            "identity",
            verify.INCONCLUSIVE,
            ["receiver_policy_incomplete: receiver policy names no expected identity"],
            {"actor": actor, "signer_id": signer},
        )
    failures: list[str] = []
    expected_actor = expected.get("actor")
    expected_operator = expected.get("operator")
    if actor != expected_actor:
        failures.append(
            f"identity_mismatch: receipt actor {actor!r} is not the receiver's expected agent "
            f"{expected_actor!r}"
        )
    if expected_operator and signer != expected_operator:
        failures.append(
            f"identity_mismatch: receipt signer_id {signer!r} is not the receiver's expected operator "
            f"{expected_operator!r}"
        )
    actor_operator = actor.rsplit("@", 1)[1] if isinstance(actor, str) and "@" in actor else None
    if actor_operator is None:
        failures.append("identity_mismatch: receipt actor carries no operator")
    elif signer and actor_operator != signer:
        failures.append(
            f"identity_mismatch: actor operator {actor_operator!r} differs from signer_id {signer!r}"
        )
    return verify.Layer(
        "identity",
        verify.FAIL if failures else verify.PASS,
        failures,
        {
            "actor": actor,
            "actor_operator": actor_operator,
            "signer_id": signer,
            "expected_actor": expected_actor,
            "expected_operator": expected_operator,
        },
    )


def _receiver_policy_layer(
    receipt: dict, current: delegation.Delegation, policy: dict, expected_digest: str
) -> verify.Layer:
    action = receipt.get("action") if isinstance(receipt.get("action"), dict) else {}
    failures: list[str] = []
    expected_capability = policy.get("expected_capability_id")
    expected_operation = policy.get("expected_operation")
    if expected_capability and action.get("capability_id") != expected_capability:
        failures.append(
            f"receiver_policy_mismatch: receipt capability {action.get('capability_id')!r} is not "
            f"the expected {expected_capability!r}"
        )
    if expected_capability and current.contract_id != expected_capability:
        failures.append(
            f"receiver_policy_mismatch: delegation contract {current.contract_id!r} is not the "
            f"expected {expected_capability!r}"
        )
    if current.expected_effect_digest != expected_digest:
        failures.append(
            "receiver_policy_mismatch: delegation expected effect digest does not equal the "
            "receiver's own expected effect digest"
        )
    if expected_operation and current.operations and expected_operation not in current.operations:
        failures.append(
            f"receiver_policy_mismatch: expected operation {expected_operation!r} is not in "
            f"delegation operations {list(current.operations)!r}"
        )
    return verify.Layer(
        "receiver_policy",
        verify.FAIL if failures else verify.PASS,
        failures,
        {
            "policy_id": policy.get("policy_id"),
            "expected_capability_id": expected_capability,
            "expected_operation": expected_operation,
            "expected_effect_digest": expected_digest,
        },
    )


def _revocation_layer(
    current: delegation.Delegation, authorization_doc: Any, policy: dict
) -> verify.Layer:
    revoked = {item for item in (policy.get("revoked_authority_ids") or []) if isinstance(item, str)}
    candidates: dict[str, str] = {"delegation": current.delegation_id}
    if isinstance(authorization_doc, Mapping) and isinstance(authorization_doc.get("id"), str):
        candidates["authorization"] = authorization_doc["id"]
    matched = [f"{kind}:{value}" for kind, value in candidates.items() if value in revoked]
    if matched:
        return verify.Layer(
            "authority_revocation",
            verify.FAIL,
            [
                f"authority_revoked: {', '.join(matched)} is withdrawn by receiver policy "
                f"{policy.get('policy_id')!r}"
            ],
            {"policy_id": policy.get("policy_id"), "checked": candidates, "revoked": matched},
        )
    return verify.Layer(
        "authority_revocation",
        verify.PASS,
        [],
        {"policy_id": policy.get("policy_id"), "checked": candidates, "revoked_ids": sorted(revoked)},
    )


def _evidence_basis(
    result: verify.Result,
    *,
    receipt: dict,
    evidence: Any,
    policy: dict,
) -> dict:
    layers = {layer.name: layer for layer in result.layers}
    provenance = (
        evidence.get("provenance")
        if isinstance(evidence, Mapping) and isinstance(evidence.get("provenance"), Mapping)
        else {}
    )
    synthetic_declared = (
        provenance.get("synthetic") is True and provenance.get("data_origin") == "synthetic"
    )
    checks = [
        ("issuer_trust", "receipt signing key is accepted by the receiver's pinned trust store"),
        ("integrity", "receipt Merkle root and signature verified by the independent nti-conformance verifier"),
        ("authority", "receipt authority layer verified by nti-conformance"),
        ("effect_binding", "receipt action.payload_hash equals the receiver's own expected effect digest"),
        ("authorization", "approver signature covers this principal, contract, exact effect and window"),
        ("delegation_signature", "delegator signature over nti.delegation/2 verified with nti-conformance"),
        ("delegation", "receipt is bound to the presented delegation id, contract, effect and actor"),
        ("delegation_scope", "delegation scope covers the operation and effect at the verification instant"),
        ("identity", "receipt actor and signer operator match the receiver's expected identity"),
        ("receiver_policy", "capability, operation and effect match the receiver's own policy"),
        ("evidence", "supplied browser evidence hashes to the digest committed by the signed receipt"),
        ("authority_revocation", "delegated authority is not in the receiver's revocation list"),
        ("replay", "receipt has not already been accepted by this receiver"),
    ]
    independently_verified = [
        {"check": name, "basis": "independently_verified", "detail": description}
        for name, description in checks
        if layers.get(name) is not None and layers[name].verdict == verify.PASS
    ]

    if evidence is None:
        asserted = [
            {
                "item": "browser execution evidence",
                "basis": "missing",
                "note": "No browser evidence was supplied; the receipt's committed digest has no content to match.",
            }
        ]
    else:
        asserted = [
            {
                "item": "browser execution events and page content",
                "basis": "asserted",
                "by": provenance.get("producer") or "producer",
                "synthetic": synthetic_declared,
                "note": (
                    "Producer-declared browser evidence. The receipt binds its digest, but does not prove "
                    "the events occurred in a real browser or that Browserbase produced them."
                ),
            },
            {
                "item": "observed execution effect",
                "basis": "asserted_by_issuer",
                "by": receipt.get("signer_id") or receipt.get("action", {}).get("signer_id"),
                "synthetic": synthetic_declared,
                "note": (
                    "The receipt's own account of the executed effect. No party independent of the "
                    "producer confirmed the effect."
                ),
            },
        ]

    synthetic = {
        "declared": synthetic_declared,
        "data_origin": provenance.get("data_origin"),
        "provider": provenance.get("provider"),
        "source_authenticity": provenance.get("source_authenticity"),
        "statement": provenance.get("provider_statement"),
        "items": (
            ["bundle", "session", "task", "events", "content", "metadata"]
            if synthetic_declared
            else []
        ),
        "note": (
            "Every item in this synthetic bundle carries synthetic=true. It was produced locally, "
            "not by Browserbase."
            if synthetic_declared
            else (
                "No synthetic label was found in the supplied evidence."
                if evidence is not None
                else "No evidence was supplied, so synthetic or real origin is not established."
            )
        ),
    }
    return {
        "synthetic": synthetic,
        "asserted": asserted,
        "independently_verified": independently_verified,
    }


def _reliance(final: str) -> tuple[str, str]:
    if final == verify.PASS:
        return (
            ACCEPT_EVIDENCE_ONLY,
            "All receiver-required checks passed. The receiver relies on the evidence only within its "
            "stated basis: this is synthetic test evidence, and source authenticity is not established.",
        )
    if final == verify.INCONCLUSIVE:
        return (
            HOLD,
            "The evidence is incomplete or unevaluated. The receiver will not rely on it; supply the "
            "missing material or treat the question as unanswered. INCONCLUSIVE is never PASS.",
        )
    return (
        REFUSE,
        "At least one check found a definite contradiction or a policy violation. The receiver refuses "
        "to rely on this evidence.",
    )


def _build_report(
    result: verify.Result,
    *,
    receipt: dict,
    evidence: Any,
    policy: dict,
    trust_store: dict,
) -> dict:
    final = result.final
    decision, why = _reliance(final)
    basis = _evidence_basis(result, receipt=receipt, evidence=evidence, policy=policy)
    report = result.as_dict()
    report["schema"] = RECEIVER_REPORT_SCHEMA
    report["final_verdict"] = final
    report["exit_code"] = result.exit_code
    report["reasons"] = result.reasons
    report["receiver_policy"] = {
        "policy_id": policy.get("policy_id"),
        "trust_store_policy_id": trust_store.get("policy_id"),
        "reliance_decision": decision,
        "why": why,
    }
    report["reliance"] = {
        "decision": decision,
        "why": why,
        "synthetic": basis["synthetic"]["declared"],
        "source_authenticity": "not_established",
        "what_a_pass_establishes": list(WHAT_A_PASS_ESTABLISHES),
        "what_a_pass_does_not_establish": list(WHAT_A_PASS_DOES_NOT_ESTABLISH),
    }
    report["evidence_basis"] = basis
    report["provenance_note"] = (
        "The receipt signature and Merkle root establish cryptographic integrity of the signed bytes. "
        "The evidence digest binds the supplied browser evidence to the receipt. A digest or signature "
        "does not prove that Browserbase produced the evidence, and this example does not claim "
        "it did."
    )
    return report


def verify_bundle(
    bundle_path: str | Path,
    policy_path: str | Path,
    *,
    now_ms: int,
    replay_state_path: str | Path,
) -> dict:
    policy = load_policy(policy_path)
    trust_store = policy["trust_store"]
    try:
        bundle = transport.read(bundle_path)
    except transport.BundleError as exc:
        raise ReceiverInputError(str(exc)) from exc

    receipt = bundle.receipt
    attachments = bundle.attachments
    evidence = attachments.get("observation")
    delegation_doc = attachments.get("delegation")
    authorizations_presented = attachments.get("authorizations") or []
    authorization_doc = authorizations_presented[0] if authorizations_presented else None
    expected_digest = receipts.digest_of_effect(policy["expected_effect"])

    try:
        current = delegation.parse_checked(
            delegation_doc, signers=policy.get("delegation_signers") or {}
        )
    except delegation.DelegationError as exc:
        definite = str(exc).startswith(
            (delegation.UNSIGNED, delegation.BAD_SIGNATURE, delegation.UNKNOWN_SIGNER)
        )
        layers = [
            verify.Layer(
                "delegation_signature",
                verify.FAIL if definite else verify.INCONCLUSIVE,
                [str(exc)],
                {"require_signature": True},
            ),
            _evidence_layer(receipt, evidence, policy.get("require_provenance", True)),
        ]
        result = verify.Result(
            domain="agent-to-agent",
            receipt_id=receipt.get("receipt_id"),
            issuer=receipts.issuer_of(receipt),
            layers=layers,
            evidence={"effect": {"status": "not_established", "confirmed": False}},
        )
        return _build_report(
            result, receipt=receipt, evidence=evidence, policy=policy, trust_store=trust_store
        )

    with tempfile.TemporaryDirectory() as directory:
        receipt_path = Path(directory) / "receipt.json"
        receipt_path.write_text(
            json.dumps(receipt, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        result = verify.verify_receipt(
            receipt_path=receipt_path,
            trust_store=trust_store,
            domain="agent-to-agent",
            expected_effect=expected_digest,
            replay_store=replay.ReplayStore(
                replay_state_path, policy=policy.get("replay_policy", "reject")
            ),
            authorization_request={
                "authorizations": authorizations_presented or None,
                "signers": policy.get("authorization_signers") or [],
                "principal": current.delegate,
                "contract_id": current.contract_id,
                "arguments": policy["expected_effect"],
                "now_ms": int(now_ms),
            },
            effect_description="synthetic browser observation task",
        )

    result.layers.append(
        verify.Layer(
            "delegation_signature",
            verify.PASS,
            [],
            {
                "key_id": current.signature_key_id,
                "schema": current.raw.get("schema"),
                "require_signature": True,
            },
        )
    )
    bound = delegation.bind_receipt(current, receipt)
    result.layers.append(
        verify.Layer(
            "delegation",
            verify.PASS if bound.ok else verify.FAIL,
            [] if bound.ok else [f"{bound.why}: {bound.detail}"],
            {"delegation_id": current.delegation_id, "parent": current.parent_delegation_id},
        )
    )
    decision = delegation.evaluate(
        current,
        delegate=current.delegate,
        operation=policy.get("expected_operation") or "",
        now_ms=int(now_ms),
        effect=policy["expected_effect"],
        parent=None,
    )
    result.layers.append(
        verify.Layer(
            "delegation_scope",
            verify.PASS if decision.ok else verify.FAIL,
            [] if decision.ok else [f"{decision.why}: {decision.detail}"],
            {
                "operation": decision.operation,
                "units": decision.units,
                "now_ms": int(now_ms),
            },
        )
    )
    result.layers.append(_identity_layer(receipt, policy))
    result.layers.append(_evidence_layer(receipt, evidence, policy.get("require_provenance", True)))
    result.layers.append(_receiver_policy_layer(receipt, current, policy, expected_digest))
    result.layers.append(_revocation_layer(current, authorization_doc, policy))
    return _build_report(
        result, receipt=receipt, evidence=evidence, policy=policy, trust_store=trust_store
    )


def render(report: dict, stream=sys.stdout) -> None:
    print(f"{report['final_verdict']}: {report['domain']} receipt={report.get('receipt_id')}", file=stream)
    if report.get("issuer"):
        print(f"  issuer: {report['issuer']}", file=stream)
    for name, layer in report["layers"].items():
        print(f"  {name}: {layer['verdict']}", file=stream)
        for reason in layer.get("reasons") or []:
            marker = "FAIL" if layer["verdict"] == verify.FAIL else (
                "?" if layer["verdict"] == verify.INCONCLUSIVE else "note"
            )
            print(f"    {marker} {reason}", file=stream)
    basis = report["evidence_basis"]
    print("  evidence basis:", file=stream)
    print(
        f"    synthetic: {basis['synthetic']['declared']} "
        f"(data_origin={basis['synthetic']['data_origin']}, provider={basis['synthetic']['provider']})",
        file=stream,
    )
    print("    asserted:", file=stream)
    for item in basis["asserted"]:
        print(f"      - {item['item']} ({item['basis']}): {item.get('note', '')}", file=stream)
    print(
        "    independently verified: "
        + (", ".join(item["check"] for item in basis["independently_verified"]) or "(none)"),
        file=stream,
    )
    print(f"  reliance: {report['reliance']['decision']}", file=stream)
    print(f"    {report['reliance']['why']}", file=stream)
    print(f"  note: {report['provenance_note']}", file=stream)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--bundle", required=True)
    parser.add_argument("--policy", required=True)
    parser.add_argument("--replay-state", required=True)
    parser.add_argument(
        "--now-ms",
        type=int,
        required=True,
        help="verification instant in Unix milliseconds; the receiver does not guess the time",
    )
    parser.add_argument("--report", help="write the JSON verdict to this path")
    parser.add_argument("--json", action="store_true", dest="as_json")
    args = parser.parse_args(argv)

    try:
        report = verify_bundle(
            args.bundle,
            args.policy,
            now_ms=args.now_ms,
            replay_state_path=args.replay_state,
        )
    except ReceiverInputError as exc:
        print(f"not adjudicated: {exc}", file=sys.stderr)
        return EXIT_UNREADABLE

    if args.report:
        target = Path(args.report)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if args.as_json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        render(report)
    return report["exit_code"]


if __name__ == "__main__":
    sys.exit(main())
