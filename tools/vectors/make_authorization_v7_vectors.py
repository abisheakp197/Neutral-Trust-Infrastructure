"""Build the /7 authorization vectors, one directory per case.

Each directory is a receipt plus everything a receiver supplies to judge it --
keyring, policy, admission policy, signed authority-state statement -- and an
`expected.json` naming the verdict, the exit code, the authorized-execution
answer and the state of every dimension that case is about.

    python tools/vectors/make_authorization_v7_vectors.py

Every case is signed with throwaway keys generated per run, so a regenerated set
has different bytes and the same verdicts. The vector directories are committed;
this script is how they are rebuilt.
"""

from __future__ import annotations

import json
import pathlib
import shutil
import sys

from dilithium_py.ml_dsa import ML_DSA_87

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "nti-conformance" / "src"))

from nti_conformance import grants  # noqa: E402
from nti_conformance.authorization_v7 import policy_digest  # noqa: E402
from nti_conformance.authorization_v7 import load_keyring  # noqa: E402,F401
from nti_conformance.canonical import canonical_bytes, merkle_root, sha256_hex  # noqa: E402

OUT = ROOT / "interop" / "authorization-v7-vectors"
ALG = "ML-DSA-87"

GATE_PK, GATE_SK = ML_DSA_87.keygen()
GRANT_PK, GRANT_SK = ML_DSA_87.keygen()
OPS_PK, OPS_SK = ML_DSA_87.keygen()
SPARE_PK, SPARE_SK = ML_DSA_87.keygen()


def key_id(pk: bytes) -> str:
    return "sha256:" + sha256_hex(pk)


GATE_ID = key_id(GATE_PK)
GRANT_ID = key_id(GRANT_PK)
OPS_ID = key_id(OPS_PK)
SPARE_ID = key_id(SPARE_PK)

AUTHORIZED_AT = "2027-05-01T09:00:00Z"
EXPIRES_AT = "2027-05-01T17:00:00Z"
ISSUED_AT = "2027-05-01T10:00:00Z"
RECORDED_AT = "2027-05-01T09:59:30Z"
STATE_ISSUED_AT = "2027-05-01T18:00:00Z"
CURRENT_UNTIL = "2027-05-01T19:00:00Z"
LINK_ISSUED_AT = "2027-05-01T09:05:00Z"
LINK_EXPIRES_AT = "2027-05-01T16:00:00Z"

ORG = "org:example"
AUTHORIZER = "org:example:authority"
OPS = "org:example:ops"
ACTOR = "agent:reports-reader@org:example"
REVOKED_AT = "2027-05-01T09:30:00Z"

PARAMETERS = {"amount": 400, "resource": "report:2027-q1"}
PAYLOAD = sha256_hex(canonical_bytes(PARAMETERS))


def sign(sk, document: dict) -> str:
    return ML_DSA_87.sign(sk, canonical_bytes(document)).hex()


def resign(sk, block: dict, key: str) -> dict:
    """Sign a block that may already carry a signature, without covering it."""
    block = {k: v for k, v in block.items() if k != "signature"}
    block["signature"] = {"alg": ALG, "key_id": key, "value": sign(sk, block)}
    return block


def snapshot(*, revoked_at=None, issued_at=STATE_ISSUED_AT, next_update=CURRENT_UNTIL) -> dict:
    body = {
        "schema": "nti.authority-state/1",
        "authorizer_id": AUTHORIZER,
        "authorized_at": AUTHORIZED_AT,
        "expires_at": EXPIRES_AT,
        "revoked_at": revoked_at,
        "issued_at": issued_at,
    }
    if next_update is not None:
        body["next_update"] = next_update
    body["signature"] = {"alg": ALG, "key_id": GRANT_ID, "value": sign(GRANT_SK, body)}
    return body


def snapshot_ref(document: dict) -> str:
    return "sha256:" + sha256_hex(
        canonical_bytes({k: v for k, v in document.items() if k != "signature"})
    )


def policy(
    *,
    policy_id="policy:example:purchasing/1",
    evaluate_authority_at="authority-at-execution",
    require_delegation_attestation=True,
    max_delegation_depth=4,
    require_revocation_evidence=True,
    unknown_scope_constraint="report",
) -> dict:
    return {
        "schema": "nti.policy/1",
        "policy_id": policy_id,
        "version": "1",
        "evaluate_authority_at": evaluate_authority_at,
        "require_delegation_attestation": require_delegation_attestation,
        "max_delegation_depth": max_delegation_depth,
        "require_revocation_evidence": require_revocation_evidence,
        "unknown_scope_constraint": unknown_scope_constraint,
    }


def policy_block_for(document: dict) -> dict:
    """The block a grant carries: the policy's identity, not the policy itself."""
    return {
        "policy_id": document["policy_id"],
        "version": document["version"],
        "digest": policy_digest(document),
        "evaluate_authority_at": document["evaluate_authority_at"],
    }


def authority(
    *,
    scope=None,
    subject_id=OPS,
    state_ref=None,
    policy_block=None,
    policy_doc=None,
    authorized_at=AUTHORIZED_AT,
    expires_at=EXPIRES_AT,
    approved=PAYLOAD,
    schema="nti.authority/2",
) -> dict:
    block = {
        "schema": schema,
        "authorizer_id": AUTHORIZER,
        "authorizer_key_id": GRANT_ID,
        "subject_id": subject_id,
        "approved_effect_digest": approved,
        "scope": scope if scope is not None else {"capability": "reports:read", "amount_max": 5000},
        "authorized_at": authorized_at,
        "expires_at": expires_at,
        "policy": policy_block
        if policy_block is not None
        else policy_block_for(policy_doc if policy_doc is not None else policy()),
        "revocation_ref": state_ref,
    }
    block["authorization_id"] = grants.named_id(block, "authorization_id")
    block["signature"] = {"alg": ALG, "key_id": GRANT_ID, "value": sign(GRANT_SK, block)}
    return block


def link(
    *,
    parent_id,
    issuer_id=OPS,
    issuer_key=OPS_ID,
    subject_id=ACTOR,
    scope=None,
    issued_at=LINK_ISSUED_AT,
    expires_at=LINK_EXPIRES_AT,
    parent_ref=None,
) -> dict:
    body = {
        "schema": grants.DELEGATION_SCHEMA,
        "issuer_id": issuer_id,
        "issuer_key_id": issuer_key,
        "subject_id": subject_id,
        "scope": scope if scope is not None else {"capability": "reports:read", "amount_max": 1000},
        "issued_at": issued_at,
        "expires_at": expires_at,
        "parent_authorization_id": parent_ref if parent_ref is not None else parent_id,
    }
    body["delegation_id"] = grants.named_id(body, "delegation_id")
    body["signature"] = {"alg": ALG, "key_id": issuer_key, "value": sign(OPS_SK, body)}
    return body


def receipt_(
    *,
    authority_block,
    delegation=None,
    capability="reports:read",
    parameters=PARAMETERS,
    payload=PAYLOAD,
    decision="Allow",
    actor=ACTOR,
    status_block=None,
    acceptance=None,
) -> dict:
    action = {
        "actor": actor,
        "signer_id": ORG,
        "capability_id": capability,
        "capability_token_ref": "auth:" + sha256_hex(b"token"),
        "parameters": parameters,
        "payload_hash": payload,
    }
    if actor is None:
        del action["actor"]
    body = {
        "schema": "nti.receipt.pq/7",
        "receipt_id": "8f14e45f-ceea-467a-9c1e-0000000000%d" % (len(CASES) + 1),
        "issued_at": ISSUED_AT,
        "action": action,
        "decision": decision,
        "observed_status": status_block
        if status_block is not None
        else {
            "reported_mode": "status_read",
            "reason_code": "executed",
            "source_id": "status:example:authority-registry",
            "response_digest": "c" * 64,
            "revoked_at": None,
            "recorded_at": RECORDED_AT,
        },
        "authority": authority_block,
        "delegation": delegation if delegation is not None else [],
    }
    if acceptance is not None:
        body["acceptance"] = acceptance
    leaves = [
        sha256_hex(canonical_bytes(body["action"])),
        sha256_hex(canonical_bytes({"decision": body["decision"]})),
        sha256_hex(canonical_bytes(body["observed_status"])),
        sha256_hex(canonical_bytes({"receipt_id": body["receipt_id"], "issued_at": body["issued_at"]})),
        sha256_hex(canonical_bytes(body["authority"])),
        sha256_hex(canonical_bytes({"delegation": body["delegation"]})),
    ]
    body["merkle_root"] = merkle_root(leaves)
    body["signature"] = {"alg": ALG, "key_id": GATE_ID, "value": sign(GATE_SK, body)}
    return body


def admission(
    *,
    admission_id="admission:example:supplier-a/1",
    trusted=None,
    required_dims=None,
    required_policy=None,
) -> dict:
    return {
        "schema": "nti.admission/1",
        "admission_id": admission_id,
        "trusted_authorizers": trusted
        if trusted is not None
        else [{"authorizer_id": AUTHORIZER, "key_id": GRANT_ID}],
        "required_dimensions": required_dims
        if required_dims is not None
        else [
            "authority_validity",
            "capability_validity",
            "delegation_validity",
            "revocation_status",
            "policy_compliance",
            "authorization_decision",
            "expected_effect_match",
            "observed_execution_effect",
            "evaluation_time_validity",
        ],
        "required_policy_digest": required_policy,
    }


def keyring_document(*extra: tuple[bytes, bytes]) -> dict:
    entries = [{"key_id": GRANT_ID, "public_key": GRANT_PK.hex()}]
    for pk, _ in extra:
        entries.append({"key_id": key_id(pk), "public_key": pk.hex()})
    return {"schema": "nti.keyring/1", "keys": entries}


CASES: list[dict] = []


def case(name, *, receipt_doc, expect, why, keyring=None, policy_doc=None, admission_doc=None,
         state=None, states=None, args=None):
    CASES.append(
        {
            "name": name,
            "receipt": receipt_doc,
            "expect": expect,
            "why": why,
            "keyring": keyring,
            "policy": policy_doc,
            "admission": admission_doc,
            "state": state,
            "states": states,
            "args": args or [],
        }
    )


BASE_ARGS = [
    "--require-authorized-execution",
    "--signer-key-id", GATE_ID,
    "--keyring", "keyring.json",
    "--policy-file", "policy.json",
    "--admission", "admission.json",
    "--authority-state", "authority-state.json",
]


def build() -> None:
    live = snapshot()
    live_ref = snapshot_ref(live)

    # 01 -- everything lines up: chain of one link, policy satisfied, live.
    one = link(parent_id=None)
    auth = authority(state_ref=live_ref)
    one["parent_authorization_id"] = auth["authorization_id"]
    one["delegation_id"] = grants.named_id(one, "delegation_id")
    one = resign(OPS_SK, one, OPS_ID)
    case(
        "01-established",
        receipt_doc=receipt_(authority_block=auth, delegation=[one]),
        expect={
            "verdict": "PASS",
            "exit": 0,
            "authorized_execution": "established",
            "dimensions": {
                "authority_validity": "established",
                "capability_validity": "established",
                "delegation_validity": "established",
                "revocation_status": "established",
                "policy_compliance": "established",
                "authorization_decision": "established",
                "expected_effect_match": "established",
                "observed_execution_effect": "established",
                "evaluation_time_validity": "established",
                "receiver_admission": "established",
            },
        },
        why="a signed grant to the ops team, one link narrowing it to the agent that acted, a policy "
            "the receiver holds, a bound statement recording no revocation, and an admission policy "
            "that accepts this authorizer: every question is answered",
        keyring=keyring_document((GATE_PK, GATE_SK), (OPS_PK, OPS_SK)),
        policy_doc=policy(),
        admission_doc=admission(),
        state=live,
        args=BASE_ARGS,
    )

    # 02 -- the action asks for a capability the grant never covered.
    doc02 = policy(require_delegation_attestation=False)
    auth02 = authority(state_ref=live_ref, policy_doc=doc02)
    case(
        "02-capability-outside-scope",
        receipt_doc=receipt_(
            authority_block=auth02,
            delegation=[],
            capability="transfers:write",
            actor=OPS,
        ),
        expect={
            "verdict": "FAIL",
            "exit": 1,
            "authorized_execution": "contradicted",
            "dimensions": {"capability_validity": "contradicted", "authority_validity": "established"},
        },
        why="the grant covers reports:read and the receipt acts on transfers:write: the scope is "
            "evidence, and reading it is the difference between a receipt and a claim",
        keyring=keyring_document((GATE_PK, GATE_SK)),
        policy_doc=doc02,
        admission_doc=admission(),
        state=live,
        args=BASE_ARGS,
    )

    # 03 -- a link that widens the scope it was handed.
    auth03 = authority(state_ref=live_ref)
    wide = link(
        parent_id=auth03["authorization_id"],
        scope={"capability": ["reports:read", "transfers:write"], "amount_max": 1000},
    )
    case(
        "03-delegation-widens",
        receipt_doc=receipt_(authority_block=auth03, delegation=[wide]),
        expect={
            "verdict": "FAIL",
            "exit": 1,
            "authorized_execution": "contradicted",
            "dimensions": {"delegation_validity": "contradicted"},
        },
        why="the link hands the agent transfers:write, which the grant above it never carried: "
            "attenuation is the thing a chain is for",
        keyring=keyring_document((GATE_PK, GATE_SK), (OPS_PK, OPS_SK)),
        policy_doc=policy(),
        admission_doc=admission(),
        state=live,
        args=BASE_ARGS,
    )

    # 04 -- a chain whose second producer is not the first's subject.
    auth04 = authority(state_ref=live_ref)
    broken = link(parent_id=auth04["authorization_id"], issuer_id="org:other:ops")
    case(
        "04-delegation-chain-broken",
        receipt_doc=receipt_(authority_block=auth04, delegation=[broken]),
        expect={
            "verdict": "FAIL",
            "exit": 1,
            "authorized_execution": "contradicted",
            "dimensions": {"delegation_validity": "contradicted"},
        },
        why="the grant delegates to org:example:ops and the next link is issued by org:other:ops: "
            "the chain is not continuous, so the grant did not reach the actor",
        keyring=keyring_document((GATE_PK, GATE_SK), (OPS_PK, OPS_SK)),
        policy_doc=policy(),
        admission_doc=admission(),
        state=live,
        args=BASE_ARGS,
    )

    # 05 -- a cycle: the agent delegates back to the principal above it.
    auth05 = authority(state_ref=live_ref)
    first = link(parent_id=auth05["authorization_id"], subject_id=OPS)
    back = link(
        parent_id=grants.named_id(first, "delegation_id"),
        issuer_id=OPS,
        subject_id=OPS,
        parent_ref=grants.named_id(first, "delegation_id"),
    )
    back = resign(OPS_SK, back, OPS_ID)
    case(
        "05-delegation-cycle",
        receipt_doc=receipt_(authority_block=auth05, delegation=[first, back]),
        expect={
            "verdict": "FAIL",
            "exit": 1,
            "authorized_execution": "contradicted",
            "dimensions": {"delegation_validity": "contradicted"},
        },
        why="the second link delegates back to the principal that issued the first: a cycle cannot "
            "carry authority forward",
        keyring=keyring_document((GATE_PK, GATE_SK), (OPS_PK, OPS_SK)),
        policy_doc=policy(),
        admission_doc=admission(),
        state=live,
        args=BASE_ARGS,
    )

    # 06 -- a link that outlives the grant it rests on.
    auth06 = authority(state_ref=live_ref)
    long_link = link(parent_id=auth06["authorization_id"], expires_at="2027-05-01T20:00:00Z")
    case(
        "06-delegation-outlives-parent",
        receipt_doc=receipt_(authority_block=auth06, delegation=[long_link]),
        expect={
            "verdict": "FAIL",
            "exit": 1,
            "authorized_execution": "contradicted",
            "dimensions": {"delegation_validity": "contradicted"},
        },
        why="the link expires at 20:00 and the grant expires at 17:00: a delegation cannot outlive "
            "the authority it was cut from",
        keyring=keyring_document((GATE_PK, GATE_SK), (OPS_PK, OPS_SK)),
        policy_doc=policy(),
        admission_doc=admission(),
        state=live,
        args=BASE_ARGS,
    )

    # 07 -- a link signed by a key the receiver was never given.
    auth07 = authority(state_ref=live_ref)
    unkeyed = link(parent_id=auth07["authorization_id"], issuer_key=SPARE_ID)
    unkeyed = resign(SPARE_SK, unkeyed, SPARE_ID)
    case(
        "07-delegation-unkeyed",
        receipt_doc=receipt_(authority_block=auth07, delegation=[unkeyed]),
        expect={
            "verdict": "INCONCLUSIVE",
            "exit": 2,
            "authorized_execution": "not_established",
            "dimensions": {"delegation_validity": "not_established"},
        },
        why="the link names a key this receiver does not hold: not configured is not forged, and "
            "the answer is that the evidence cannot settle it, not that it is false",
        keyring=keyring_document((GATE_PK, GATE_SK), (OPS_PK, OPS_SK)),
        policy_doc=policy(),
        admission_doc=admission(),
        state=live,
        args=BASE_ARGS,
    )

    # 08 -- withdrawn before the instant the policy governs.
    revoked = snapshot(revoked_at=REVOKED_AT)
    auth08 = authority(state_ref=snapshot_ref(revoked))
    one08 = link(parent_id=auth08["authorization_id"])
    case(
        "08-revoked-before-instant",
        receipt_doc=receipt_(authority_block=auth08, delegation=[one08]),
        expect={
            "verdict": "FAIL",
            "exit": 1,
            "authorized_execution": "contradicted",
            "dimensions": {"revocation_status": "contradicted", "evaluation_time_validity": "contradicted"},
        },
        why="the authority was withdrawn at 09:30 and the policy governs authority at the execution "
            "instant 09:59:30: the grant was gone before the action",
        keyring=keyring_document((GATE_PK, GATE_SK), (OPS_PK, OPS_SK)),
        policy_doc=policy(),
        admission_doc=admission(),
        state=revoked,
        args=BASE_ARGS,
    )

    # 09 -- a statement that is signed, and is not the one the grant names.
    other = snapshot()
    other["issued_at"] = "2027-05-01T19:00:00Z"
    other = resign(GRANT_SK, other, GRANT_ID)
    auth09 = authority(state_ref=snapshot_ref(live))
    one09 = link(parent_id=auth09["authorization_id"])
    case(
        "09-revocation-statement-unbound",
        receipt_doc=receipt_(authority_block=auth09, delegation=[one09]),
        expect={
            "verdict": "INCONCLUSIVE",
            "exit": 2,
            "authorized_execution": "not_established",
            "dimensions": {"revocation_status": "not_established"},
        },
        why="the receiver is handed a different statement from the one the grant commits to. A "
            "revocation answer is only evidence if it is the answer that was bound, so the question "
            "is unanswered rather than contradicted: a substituted statement proves nothing about "
            "the grant, and FAIL would say the grant was dead. The substitution is named in the "
            "evidence list, and with no statement of record the receipt cannot reach PASS",
        keyring=keyring_document((GATE_PK, GATE_SK), (OPS_PK, OPS_SK)),
        policy_doc=policy(),
        admission_doc=admission(),
        state=other,
        args=BASE_ARGS,
    )

    # 10 -- no statement at all.
    doc10 = policy(require_revocation_evidence=False)
    auth10 = authority(state_ref=live_ref, policy_doc=doc10)
    one10 = link(parent_id=auth10["authorization_id"])
    case(
        "10-revocation-evidence-missing",
        receipt_doc=receipt_(authority_block=auth10, delegation=[one10]),
        expect={
            "verdict": "INCONCLUSIVE",
            "exit": 2,
            "authorized_execution": "not_established",
            "dimensions": {"revocation_status": "not_established"},
        },
        why="nothing independent of the issuer was supplied, so whether the grant was live is not "
            "answered; the receipt's own status field is the claim under examination",
        keyring=keyring_document((GATE_PK, GATE_SK), (OPS_PK, OPS_SK)),
        policy_doc=doc10,
        admission_doc=admission(),
        state=None,
        args=[
            "--require-authorized-execution",
            "--signer-key-id", GATE_ID,
            "--keyring", "keyring.json",
            "--policy-file", "policy.json",
            "--admission", "admission.json",
        ],
    )

    # 11 -- the receiver holds a policy that is not the one the receipt names.
    auth11 = authority(state_ref=live_ref)
    one11 = link(parent_id=auth11["authorization_id"])
    case(
        "11-policy-different-document",
        receipt_doc=receipt_(authority_block=auth11, delegation=[one11]),
        expect={
            "verdict": "FAIL",
            "exit": 1,
            "authorized_execution": "contradicted",
            "dimensions": {"policy_compliance": "contradicted"},
        },
        why="the receipt names one policy digest and the receiver holds another: the decision and "
            "the rule cannot both be right",
        keyring=keyring_document((GATE_PK, GATE_SK), (OPS_PK, OPS_SK)),
        policy_doc=policy(policy_id="policy:example:purchasing/2"),
        admission_doc=admission(),
        state=live,
        args=BASE_ARGS,
    )

    # 12 -- a policy that requires delegation evidence, on a direct grant.
    auth12 = authority(state_ref=live_ref, subject_id=OPS)
    case(
        "12-policy-requires-delegation",
        receipt_doc=receipt_(authority_block=auth12, delegation=[]),
        expect={
            "verdict": "FAIL",
            "exit": 1,
            "authorized_execution": "contradicted",
            "dimensions": {"policy_compliance": "contradicted", "delegation_validity": "contradicted"},
        },
        why="the policy requires an attestation that the grant reached the actor, and the receipt "
            "carries an empty chain: the evidence does not satisfy the rule the receiver applies",
        keyring=keyring_document((GATE_PK, GATE_SK)),
        policy_doc=policy(require_delegation_attestation=True),
        admission_doc=admission(),
        state=live,
        args=BASE_ARGS,
    )

    # 13 -- the policy governs authority at acceptance and there is no acceptance.
    auth13 = authority(state_ref=live_ref)
    one13 = link(parent_id=auth13["authorization_id"])
    acceptance_policy = policy(evaluate_authority_at="authority-at-acceptance")
    auth13b = authority(
        state_ref=live_ref,
        policy_block={
            "policy_id": "policy:example:purchasing/1",
            "version": "1",
            "digest": policy_digest(acceptance_policy),
            "evaluate_authority_at": "authority-at-acceptance",
        },
    )
    one13 = link(parent_id=auth13b["authorization_id"])
    case(
        "13-acceptance-instant-missing",
        receipt_doc=receipt_(authority_block=auth13b, delegation=[one13]),
        expect={
            "verdict": "INCONCLUSIVE",
            "exit": 2,
            "authorized_execution": "not_established",
            "dimensions": {"evaluation_time_validity": "not_established", "authority_validity": "not_established"},
        },
        why="the rule the receiver holds evaluates authority at acceptance, and the receipt carries "
            "no acceptance record: the instant is missing, and a verifier that used issuance time "
            "instead would be answering a different question",
        keyring=keyring_document((GATE_PK, GATE_SK), (OPS_PK, OPS_SK)),
        policy_doc=acceptance_policy,
        admission_doc=admission(),
        state=live,
        args=BASE_ARGS,
    )

    # 14 -- the same bytes under the acceptance rule, with an acceptance record.
    accepted = receipt_(
        authority_block=auth13b,
        delegation=[one13],
        acceptance={
            "accepted_at": "2027-05-01T10:30:00Z",
            "accepted_by": "org:supplier-a",
            "response_digest": "c" * 64,
        },
    )
    auth14 = auth13b
    one14 = link(parent_id=auth14["authorization_id"])
    accepted = receipt_(authority_block=auth14, delegation=[one14],
                        acceptance={"accepted_at": "2027-05-01T10:30:00Z",
                                    "accepted_by": "org:supplier-a",
                                    "response_digest": "c" * 64})
    late = snapshot(revoked_at="2027-05-01T10:15:00Z", issued_at="2027-05-01T18:00:00Z")
    auth14 = authority(
        state_ref=snapshot_ref(late),
        policy_block={
            "policy_id": "policy:example:purchasing/1",
            "version": "1",
            "digest": policy_digest(acceptance_policy),
            "evaluate_authority_at": "authority-at-acceptance",
        },
    )
    one14 = link(parent_id=auth14["authorization_id"])
    accepted = receipt_(authority_block=auth14, delegation=[one14],
                        acceptance={"accepted_at": "2027-05-01T10:30:00Z",
                                    "accepted_by": "org:supplier-a",
                                    "response_digest": "c" * 64})
    case(
        "14-revoked-before-acceptance",
        receipt_doc=accepted,
        expect={
            "verdict": "FAIL",
            "exit": 1,
            "authorized_execution": "contradicted",
            "dimensions": {"revocation_status": "contradicted", "evaluation_time_validity": "contradicted"},
        },
        why="the same evidence EMILIA asks for: withdrawn at 10:15, accepted at 10:30, and the rule "
            "governs authority at acceptance -- so the order bound without authority",
        keyring=keyring_document((GATE_PK, GATE_SK), (OPS_PK, OPS_SK)),
        policy_doc=acceptance_policy,
        admission_doc=admission(),
        state=late,
        args=BASE_ARGS,
    )

    # 15 -- the receiver does not accept this authorizer.
    auth15 = authority(state_ref=live_ref)
    one15 = link(parent_id=auth15["authorization_id"])
    case(
        "15-admission-rejects-authorizer",
        receipt_doc=receipt_(authority_block=auth15, delegation=[one15]),
        expect={
            "verdict": "FAIL",
            "exit": 1,
            "authorized_execution": "contradicted",
            "dimensions": {"receiver_admission": "contradicted"},
        },
        why="every evidence question is answered and this receiver's admission policy does not accept "
            "the authorizer that issued the grant: the receiver's rule is not the sender's claim",
        keyring=keyring_document((GATE_PK, GATE_SK), (OPS_PK, OPS_SK)),
        policy_doc=policy(),
        admission_doc=admission(trusted=[{"authorizer_id": "org:other:authority"}]),
        state=live,
        args=BASE_ARGS,
    )

    # 16 -- parameters that are not the ones the receipt binds.
    auth16 = authority(state_ref=live_ref)
    one16 = link(parent_id=auth16["authorization_id"])
    case(
        "16-parameters-mismatch",
        receipt_doc=receipt_(
            authority_block=auth16,
            delegation=[one16],
            parameters={"amount": 400, "resource": "report:2027-q2"},
            payload=PAYLOAD,
        ),
        expect={
            "verdict": "FAIL",
            "exit": 1,
            "authorized_execution": "contradicted",
            "dimensions": {"capability_validity": "contradicted"},
        },
        why="the parameters carried differ from the payload the receipt commits to: the receipt "
            "would be checking a different action from the one it names",
        keyring=keyring_document((GATE_PK, GATE_SK), (OPS_PK, OPS_SK)),
        policy_doc=policy(),
        admission_doc=admission(),
        state=live,
        args=BASE_ARGS,
    )

    # 17 -- an amount above the bound the chain narrowed to.
    auth17 = authority(state_ref=live_ref)
    tight = link(parent_id=auth17["authorization_id"], scope={"capability": "reports:read", "amount_max": 100})
    big = {"amount": 400, "resource": "report:2027-q1"}
    case(
        "17-amount-exceeds-narrowed-scope",
        receipt_doc=receipt_(
            authority_block=auth17,
            delegation=[tight],
            parameters=big,
            payload=sha256_hex(canonical_bytes(big)),
        ),
        expect={
            "verdict": "FAIL",
            "exit": 1,
            "authorized_execution": "contradicted",
            "dimensions": {"capability_validity": "contradicted", "delegation_validity": "established"},
        },
        why="the grant allows 5000, the link narrows it to 100, the action spends 400: the action "
            "must be checked against the narrowest bound, not the widest",
        keyring=keyring_document((GATE_PK, GATE_SK), (OPS_PK, OPS_SK)),
        policy_doc=policy(),
        admission_doc=admission(),
        state=live,
        args=BASE_ARGS,
    )

    # 18 -- a constraint this verifier cannot evaluate.
    doc18 = policy(require_delegation_attestation=False)
    auth18 = authority(
        state_ref=live_ref,
        policy_doc=doc18,
        scope={"capability": "reports:read", "amount_max": 5000, "region_one_of": ["eu", "in"]},
    )
    case(
        "18-scope-constraint-unevaluated",
        receipt_doc=receipt_(authority_block=auth18, delegation=[], actor=OPS),
        expect={
            "verdict": "INCONCLUSIVE",
            "exit": 2,
            "authorized_execution": "not_established",
            "dimensions": {"capability_validity": "not_established"},
        },
        why="the grant bounds a region and the action carries no region parameter: the constraint is "
            "real and cannot be checked, which is a gap and not a pass",
        keyring=keyring_document((GATE_PK, GATE_SK)),
        policy_doc=doc18,
        admission_doc=admission(),
        state=live,
        args=BASE_ARGS,
    )

    # 19 -- a direct grant: the principal that was granted authority is the one that acted.
    doc19 = policy(require_delegation_attestation=False)
    auth19 = authority(state_ref=live_ref, subject_id=ACTOR, policy_doc=doc19)
    case(
        "19-direct-grant",
        receipt_doc=receipt_(authority_block=auth19, delegation=[]),
        expect={
            "verdict": "PASS",
            "exit": 0,
            "authorized_execution": "established",
            "dimensions": {"delegation_validity": "established", "capability_validity": "established"},
        },
        why="an empty chain is not a missing one when the grant names the actor as its subject: the "
            "authority reached the principal that acted without an intermediary",
        keyring=keyring_document((GATE_PK, GATE_SK)),
        policy_doc=doc19,
        admission_doc=admission(),
        state=live,
        args=BASE_ARGS,
    )

    # 20 -- a chain longer than the receiver allows.
    auth20 = authority(state_ref=live_ref)
    chain = []
    parent = auth20["authorization_id"]
    for index in range(3):
        step = link(parent_id=parent, subject_id=f"org:example:hop{index}" if index < 2 else ACTOR)
        chain.append(step)
        parent = step["delegation_id"]
    case(
        "20-delegation-too-deep",
        receipt_doc=receipt_(authority_block=auth20, delegation=chain),
        expect={
            "verdict": "FAIL",
            "exit": 1,
            "authorized_execution": "contradicted",
            "dimensions": {"delegation_validity": "contradicted"},
        },
        why="three links where the receiver allows two: the depth limit is a rule, so exceeding it "
            "is a finding and not a warning",
        keyring=keyring_document((GATE_PK, GATE_SK), (OPS_PK, OPS_SK)),
        policy_doc=policy(max_delegation_depth=2),
        admission_doc=admission(),
        state=live,
        args=BASE_ARGS,
    )

    # 21 -- the grant is for someone else entirely.
    doc21 = policy(require_delegation_attestation=False)
    auth21 = authority(state_ref=live_ref, subject_id="org:example:finance", policy_doc=doc21)
    case(
        "21-grant-subject-mismatch",
        receipt_doc=receipt_(authority_block=auth21, delegation=[]),
        expect={
            "verdict": "FAIL",
            "exit": 1,
            "authorized_execution": "contradicted",
            "dimensions": {"delegation_validity": "contradicted"},
        },
        why="the grant was issued to org:example:finance and the agent that acted is not it: without "
            "subject_id this question could not be asked at all",
        keyring=keyring_document((GATE_PK, GATE_SK)),
        policy_doc=doc21,
        admission_doc=admission(),
        state=live,
        args=BASE_ARGS,
    )


    # 22 -- a link introduces a capability the grant never carried.
    doc22 = policy(require_delegation_attestation=False)
    auth22 = authority(state_ref=live_ref, scope={"amount_max": 5000}, policy_doc=doc22)
    wide22 = link(parent_id=auth22["authorization_id"],
                  scope={"capability": "transfers:write", "amount_max": 100})
    case(
        "22-link-introduces-capability",
        receipt_doc=receipt_(authority_block=auth22, delegation=[wide22], capability="transfers:write", actor=ACTOR),
        expect={
            "verdict": "FAIL",
            "exit": 1,
            "authorized_execution": "contradicted",
            "dimensions": {"delegation_validity": "contradicted", "capability_validity": "contradicted"},
        },
        why="the grant names no capability, so it grants none; the link names transfers:write and the "
            "action asks for it. Both dimensions contradict: the chain invents authority, and the "
            "effective scope names no capability the action could be inside",
        keyring=keyring_document((GATE_PK, GATE_SK), (OPS_PK, OPS_SK)),
        policy_doc=doc22,
        admission_doc=admission(),
        state=live,
        args=BASE_ARGS,
    )

    # 23 -- the same chain written with the other capability spelling.
    doc23 = policy(require_delegation_attestation=False)
    auth23 = authority(state_ref=live_ref, policy_doc=doc23)
    same23 = link(parent_id=auth23["authorization_id"],
                  scope={"capabilities": ["reports:read"], "amount_max": 1000})
    case(
        "23-capability-spelling-narrows",
        receipt_doc=receipt_(authority_block=auth23, delegation=[same23]),
        expect={
            "verdict": "PASS",
            "exit": 0,
            "authorized_execution": "established",
            "dimensions": {"delegation_validity": "established", "capability_validity": "established"},
        },
        why="the draft admits `capability` and `capabilities` for the same set, so a chain that uses the "
            "other spelling attenuates. Refusing it would fail a producer who read the alternative the "
            "draft offers, and that is a false failure rather than a security control",
        keyring=keyring_document((GATE_PK, GATE_SK), (OPS_PK, OPS_SK)),
        policy_doc=doc23,
        admission_doc=admission(),
        state=live,
        args=BASE_ARGS,
    )

    # 24 -- the link names one principal and its key belongs to another.
    doc24 = policy(require_delegation_attestation=False)
    auth24 = authority(state_ref=live_ref, policy_doc=doc24)
    moved24 = link(parent_id=auth24["authorization_id"], issuer_key=SPARE_ID)
    moved24["signature"] = {"alg": ALG, "key_id": SPARE_ID, "value": sign(SPARE_SK, {k: v for k, v in moved24.items() if k != "signature"})}
    keyring24 = keyring_document((GATE_PK, GATE_SK), (OPS_PK, OPS_SK), (SPARE_PK, SPARE_SK))
    keyring24["keys"] = [
        {**entry, "identity": "org:example:elsewhere"} if entry["key_id"] == SPARE_ID else entry
        for entry in keyring24["keys"]
    ] + [{"key_id": OPS_ID, "public_key": OPS_PK.hex(), "identity": OPS}]
    case(
        "24-link-key-belongs-to-another-principal",
        receipt_doc=receipt_(authority_block=auth24, delegation=[moved24]),
        expect={
            "verdict": "FAIL",
            "exit": 1,
            "authorized_execution": "contradicted",
            "dimensions": {"delegation_validity": "contradicted"},
        },
        why="the link says it is issued by org:example:ops and the receiver's keyring registers its "
            "signing key to org:example:elsewhere. A signature proves a key, not a name; when the "
            "receiver knows whose key it is, the two must agree",
        keyring=keyring24,
        policy_doc=doc24,
        admission_doc=admission(),
        state=live,
        args=BASE_ARGS,
    )

    # 25 -- the link's key is known and its signature is wrong.
    doc25 = policy(require_delegation_attestation=False)
    auth25 = authority(state_ref=live_ref, policy_doc=doc25)
    forged25 = link(parent_id=auth25["authorization_id"])
    forged25["signature"] = {"alg": ALG, "key_id": OPS_ID, "value": "00" * 64}
    case(
        "25-link-signature-forged",
        receipt_doc=receipt_(authority_block=auth25, delegation=[forged25]),
        expect={
            "verdict": "FAIL",
            "exit": 1,
            "authorized_execution": "contradicted",
            "dimensions": {"delegation_validity": "contradicted"},
        },
        why="the receiver holds the key and the signature does not verify under it. That is a forgery, "
            "not a missing document: an unkeyed link is a gap, a wrong signature is a failure",
        keyring=keyring_document((GATE_PK, GATE_SK), (OPS_PK, OPS_SK)),
        policy_doc=doc25,
        admission_doc=admission(),
        state=live,
        args=BASE_ARGS,
    )

    # 26 -- a link this verifier cannot read.
    doc26 = policy(require_delegation_attestation=False)
    auth26 = authority(state_ref=live_ref, policy_doc=doc26)
    odd26 = link(parent_id=auth26["authorization_id"])
    odd26["schema"] = "nti.delegation/0"
    odd26 = resign(OPS_SK, odd26, OPS_ID)
    case(
        "26-link-schema-unreadable",
        receipt_doc=receipt_(authority_block=auth26, delegation=[odd26]),
        expect={
            "verdict": "INCONCLUSIVE",
            "exit": 2,
            "authorized_execution": "not_established",
            "dimensions": {"delegation_validity": "not_established"},
        },
        why="the link declares a schema this rule set does not implement. What comes after an unreadable "
            "link is unknown, including where the chain ends, so the question is unanswered rather than "
            "refused",
        keyring=keyring_document((GATE_PK, GATE_SK), (OPS_PK, OPS_SK)),
        policy_doc=doc26,
        admission_doc=admission(),
        state=live,
        args=BASE_ARGS,
    )

    # 27 -- the action sits exactly on the narrowed bound.
    doc27 = policy(require_delegation_attestation=False)
    auth27 = authority(state_ref=live_ref, policy_doc=doc27)
    exact27 = link(parent_id=auth27["authorization_id"], scope={"capability": "reports:read", "amount_max": 400})
    case(
        "27-amount-at-the-boundary",
        receipt_doc=receipt_(authority_block=auth27, delegation=[exact27]),
        expect={
            "verdict": "PASS",
            "exit": 0,
            "authorized_execution": "established",
            "dimensions": {"capability_validity": "established"},
        },
        why="`amount_max` is an inclusive bound, so 400 is inside 400. The case exists because an "
            "off-by-one in the comparison is invisible until someone writes it down",
        keyring=keyring_document((GATE_PK, GATE_SK), (OPS_PK, OPS_SK)),
        policy_doc=doc27,
        admission_doc=admission(),
        state=live,
        args=BASE_ARGS,
    )

    # 28 -- a capability and a parameter that are not ASCII.
    unicode_cap = "ドキュメント:読み取り"
    unicode_params = {"amount": 400, "resource": "report:2027-q1", "region": "日本"}
    doc28 = policy(require_delegation_attestation=False)
    unicode_payload = sha256_hex(canonical_bytes(unicode_params))
    auth28 = authority(
        state_ref=live_ref,
        scope={"capability": unicode_cap, "amount_max": 5000, "region_one_of": ["eu", "日本"]},
        policy_doc=doc28,
        approved=unicode_payload,
    )
    case(
        "28-unicode-capability-and-parameter",
        receipt_doc=receipt_(
            authority_block=auth28,
            delegation=[],
            capability=unicode_cap,
            parameters=unicode_params,
            payload=unicode_payload,
            actor=OPS,
        ),
        expect={
            "verdict": "PASS",
            "exit": 0,
            "authorized_execution": "established",
            "dimensions": {"capability_validity": "established"},
        },
        why="a capability name and a parameter value outside ASCII, carried through canonical JSON and "
            "compared for equality. The Python and TypeScript canonicalisers differ on non-BMP keys, so "
            "this case is also a small warning that equality is not a string comparison everywhere",
        keyring=keyring_document((GATE_PK, GATE_SK)),
        policy_doc=doc28,
        admission_doc=admission(),
        state=live,
        args=BASE_ARGS,
    )

    # 29 -- the authority revokes after the grant was issued.
    # The grant commits to a statement with no next_update: that is a historical
    # statement, not an assertion about the present. The revocation is supplied
    # separately by grant name and does not need next_update.
    doc29 = policy(require_delegation_attestation=False)
    placeholder29 = snapshot(next_update=None)
    auth29 = authority(state_ref=snapshot_ref(placeholder29), policy_doc=doc29)
    revoked29 = snapshot(revoked_at="2027-05-01T09:59:00Z", issued_at="2027-05-01T18:00:00Z")
    revoked29["authorization_id"] = auth29["authorization_id"]
    revoked29 = resign(GRANT_SK, revoked29, GRANT_ID)
    case(
        "29-revocation-after-issuance",
        receipt_doc=receipt_(authority_block=auth29, delegation=[link(parent_id=auth29["authorization_id"])]),
        expect={
            "verdict": "FAIL",
            "exit": 1,
            "authorized_execution": "contradicted",
            "dimensions": {"revocation_status": "contradicted"},
        },
        why="the grant committed to one statement's hash, and the authority later published a revocation "
            "that cannot carry that hash. A statement that names this grant and is signed by the key the "
            "grant calls its authoriser is bound to it too, so the revocation is reachable. Without that "
            "second binding a revocation could never be observed after issuance",
        keyring=keyring_document((GATE_PK, GATE_SK), (OPS_PK, OPS_SK)),
        policy_doc=doc29,
        admission_doc=admission(),
        state=revoked29,
        args=BASE_ARGS,
    )

    # 30 -- the statement had stopped describing the present.
    doc30 = policy(require_delegation_attestation=False)
    stale30 = snapshot()
    stale30["next_update"] = "2027-05-01T09:30:00Z"
    stale30 = resign(GRANT_SK, stale30, GRANT_ID)
    auth30 = authority(state_ref=snapshot_ref(stale30), policy_doc=doc30)
    case(
        "30-authority-state-stale",
        receipt_doc=receipt_(authority_block=auth30, delegation=[link(parent_id=auth30["authorization_id"])]),
        expect={
            "verdict": "INCONCLUSIVE",
            "exit": 2,
            "authorized_execution": "not_established",
            "dimensions": {"revocation_status": "not_established", "evaluation_time_validity": "not_established"},
        },
        why="the statement says what was true until 09:30 and the question is about 09:59:30. A "
            "statement that has stopped describing the present is not evidence about the present, and "
            "`next_update` is the field that lets a receiver say so out loud",
        keyring=keyring_document((GATE_PK, GATE_SK), (OPS_PK, OPS_SK)),
        policy_doc=doc30,
        admission_doc=admission(),
        state=stale30,
        args=BASE_ARGS,
    )

    # 31 -- the receiver holds two of the authority's statements, the later one
    # recording a withdrawal that happened after the grant was issued. The
    # grant's own reference is historical (no next_update); the later revocation
    # is a separate statement bound by grant name.
    doc31 = policy(require_delegation_attestation=False)
    historical31 = snapshot(next_update=None)
    historical31_ref = snapshot_ref(historical31)
    auth31 = authority(state_ref=historical31_ref, policy_doc=doc31)
    later31 = snapshot(revoked_at="2027-05-01T09:59:00Z", issued_at="2027-05-01T19:00:00Z")
    later31["authorization_id"] = auth31["authorization_id"]
    later31 = resign(GRANT_SK, later31, GRANT_ID)
    args31 = [
        "--require-authorized-execution",
        "--signer-key-id", GATE_ID,
        "--keyring", "keyring.json",
        "--policy-file", "policy.json",
        "--admission", "admission.json",
        "--authority-state", "authority-state-0.json",
        "--authority-state", "authority-state-1.json",
    ]
    case(
        "31-two-statements-latest-wins",
        receipt_doc=receipt_(authority_block=auth31, delegation=[link(parent_id=auth31["authorization_id"])]),
        expect={
            "verdict": "FAIL",
            "exit": 1,
            "authorized_execution": "contradicted",
            "dimensions": {"revocation_status": "contradicted"},
        },
        why="two statements signed by the authority, both bound to this grant: one records no revocation "
            "at 18:00 and one records a withdrawal at 19:00. The latest issued_at is the statement of "
            "record, so the later withdrawal speaks. A receiver that held only the earlier one would "
            "reach the other answer, which is why a statement may carry next_update",
        keyring=keyring_document((GATE_PK, GATE_SK), (OPS_PK, OPS_SK)),
        policy_doc=doc31,
        admission_doc=admission(),
        states=[historical31, later31],
        args=args31,
    )

    # 32 -- the grant's scope bounds something but names no capability.
    doc32 = policy(require_delegation_attestation=False)
    auth32 = authority(state_ref=live_ref, scope={"amount_max": 5000}, policy_doc=doc32)
    case(
        "32-scope-names-no-capability",
        receipt_doc=receipt_(authority_block=auth32, delegation=[], actor=OPS),
        expect={
            "verdict": "FAIL",
            "exit": 1,
            "authorized_execution": "contradicted",
            "dimensions": {"capability_validity": "contradicted"},
        },
        why="a scope that names no capability grants none. Reading it as `any capability` would make a "
            "grant with only a money bound into an unbounded authorisation of every operation",
        keyring=keyring_document((GATE_PK, GATE_SK)),
        policy_doc=doc32,
        admission_doc=admission(),
        state=live,
        args=BASE_ARGS,
    )

    timeline = [
        ("33-delegation-valid-at-arrival", "01-established", "2027-05-01T09:59:30Z",
         {"verdict": "PASS", "exit": 0, "authorized_execution": "established", "dimensions": {}},
         "valid at arrival: the link expiry 16:00 and the grant expiry 17:00 have not passed, and "
         "the authority statement is current at the arrival instant"),
        ("34-delegation-expired-before-arrival", "01-established", "2027-05-01T16:30:00Z",
         {"verdict": "FAIL", "exit": 1, "authorized_execution": "contradicted",
          "dimensions": {"delegation_validity": "contradicted", "receiver_admission": "contradicted"}},
         "valid at issuance but expired before arrival: the link expires at 16:00 and the arrival "
         "instant is 16:30; issuance time is not the evaluation instant"),
        ("35-delegation-expiry-boundary", "01-established", "2027-05-01T16:00:00Z",
         {"verdict": "PASS", "exit": 0, "authorized_execution": "established", "dimensions": {}},
         "the expiry instant is inclusive: at exactly 16:00 the link is still live"),
        ("36-delegation-expired-after-boundary", "01-established", "2027-05-01T16:00:01Z",
         {"verdict": "FAIL", "exit": 1, "authorized_execution": "contradicted",
          "dimensions": {"delegation_validity": "contradicted", "receiver_admission": "contradicted"}},
         "one second after the link expiry is a different answer; the boundary is part of the rule"),
        ("37-authority-expired-before-arrival", "01-established", "2027-05-01T17:30:00Z",
         {"verdict": "FAIL", "exit": 1, "authorized_execution": "contradicted",
          "dimensions": {"authority_validity": "contradicted", "delegation_validity": "contradicted",
                         "receiver_admission": "contradicted"}},
         "the grant window ends at 17:00 and the arrival instant is 17:30: authority validity and "
         "the chain that depends on it fail"),
        ("38-parent-grant-expiry", "06-delegation-outlives-parent", "2027-05-01T17:30:00Z",
         {"verdict": "FAIL", "exit": 1, "authorized_execution": "contradicted",
          "dimensions": {"authority_validity": "contradicted", "delegation_validity": "contradicted",
                         "receiver_admission": "contradicted"}},
         "the parent grant expired at 17:00 before the 17:30 arrival; the link also outlives the "
         "parent, so this is the parent-expiry interaction, not an isolated one"),
    ]
    for name, source_name, instant, expect, why in timeline:
        source = next(entry for entry in CASES if entry["name"] == source_name)
        entry = dict(source)
        entry["name"] = name
        entry["args"] = list(source["args"]) + ["--evaluate-at", instant]
        entry["expect"] = expect
        entry["why"] = why
        CASES.append(entry)


def write() -> None:
    if OUT.exists():
        shutil.rmtree(OUT)
    OUT.mkdir(parents=True)
    for entry in CASES:
        directory = OUT / entry["name"]
        directory.mkdir()
        (directory / "receipt.json").write_text(json.dumps(entry["receipt"], indent=1, sort_keys=True) + "\n")
        expect = dict(entry["expect"])
        expect["args"] = list(entry["args"])
        (directory / "expected.json").write_text(json.dumps(expect, indent=1, sort_keys=True) + "\n")
        (directory / "why.txt").write_text(entry["why"] + "\n")
        if entry["keyring"] is not None:
            (directory / "keyring.json").write_text(json.dumps(entry["keyring"], indent=1, sort_keys=True) + "\n")
        if entry["policy"] is not None:
            (directory / "policy.json").write_text(json.dumps(entry["policy"], indent=1, sort_keys=True) + "\n")
        if entry["admission"] is not None:
            (directory / "admission.json").write_text(
                json.dumps(entry["admission"], indent=1, sort_keys=True) + "\n"
            )
        if entry["state"] is not None:
            (directory / "authority-state.json").write_text(
                json.dumps(entry["state"], indent=1, sort_keys=True) + "\n"
            )
        for index, document in enumerate(entry.get("states") or []):
            (directory / f"authority-state-{index}.json").write_text(
                json.dumps(document, indent=1, sort_keys=True) + "\n"
            )
        (directory / "gate.pub").write_text(GATE_PK.hex() + "\n")
        (directory / "receipt.pub").write_text(GATE_PK.hex() + "\n")
    (OUT / "MANIFEST.json").write_text(
        json.dumps(
            {
                "schema": "nti.vectors/1",
                "rule_set": "nti.receipt.pq/7",
                "generator": "tools/vectors/make_authorization_v7_vectors.py",
                "cases": [
                    {"name": entry["name"], "verdict": entry["expect"]["verdict"], "why": entry["why"]}
                    for entry in CASES
                ],
            },
            indent=1,
            sort_keys=True,
        )
        + "\n"
    )
    print(f"wrote {len(CASES)} cases to {OUT}")


if __name__ == "__main__":
    build()
    write()
