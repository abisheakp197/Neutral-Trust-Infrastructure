"""What the adapter concludes from a request's own signed statements.

The statements here are built with agentic-datacenter's deterministic test keys
(SHA-256 of a fixed label and the issuer's name), so these are the same bytes
their scenarios present, not look-alikes. Nothing is mocked: the adapter reads
the statements, verifies the signatures, and reports what it found.
"""

from __future__ import annotations

import base64
import hashlib
import os
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

HERE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(HERE))
os.environ.setdefault("ADC_NTI_POLICY", str(HERE / "policy.example.json"))

import adapter  # noqa: E402
import authorizations  # noqa: E402
import mandates  # noqa: E402

AIR = "pod.set_supply_air_setpoint.v1"
ROTATE = "chw.rotate_lead_chiller.v1"
WHO = "agent-1"
ARGUMENTS = {"pod": "15", "setpoint_c": 21.0}


def issuer_key(name: str, generation: int = 0) -> Ed25519PrivateKey:
    label = name if generation == 0 else f"{name}\x00{generation}"
    seed = hashlib.sha256(b"agentic-datacenter mandate test key/1\x00" + label.encode()).digest()
    return Ed25519PrivateKey.from_private_bytes(seed)


def signer_key(name: str) -> Ed25519PrivateKey:
    label = b"agentic-datacenter action signer test key/1\x00" + name.encode()
    return Ed25519PrivateKey.from_private_bytes(hashlib.sha256(label).digest())


def _public(key: Ed25519PrivateKey) -> bytes:
    return key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def issuer_record(name: str, root: bool = True, generation: int = 0) -> dict:
    public = _public(issuer_key(name, generation))
    return {
        "name": name,
        "root": root,
        "alg": "Ed25519",
        "key_id": "sha256:" + hashlib.sha256(public).hexdigest(),
        "public_key": base64.b64encode(public).decode("ascii"),
        "valid_from_ms": 0,
        "valid_until_ms": None,
    }


def statement(
    contracts: list[str],
    issuer: str,
    issued_at_ms: int,
    supersedes: str | None = None,
    expires_at_ms: int | None = None,
    delegation: bool = False,
    generation: int = 0,
    principal: str = WHO,
) -> dict:
    body = {
        "schema": mandates.SCHEMA,
        "principal": principal,
        "contracts": sorted(contracts),
        "issuer": issuer,
        "issued_at_ms": issued_at_ms,
        "expires_at_ms": expires_at_ms,
        "supersedes": supersedes,
        "delegation": delegation,
        "reason": "test",
    }
    signed_bytes = mandates.canonical_json(body)
    return {
        **body,
        "id": "sha256:" + hashlib.sha256(signed_bytes).hexdigest(),
        "signature": {
            "alg": "Ed25519",
            "key_id": issuer_record(issuer, generation=generation)["key_id"],
            "value": base64.b64encode(
                issuer_key(issuer, generation).sign(signed_bytes)
            ).decode("ascii"),
        },
    }


def signer_record(name: str) -> dict:
    public = _public(signer_key(name))
    return {
        "name": name,
        "alg": "Ed25519",
        "key_id": "sha256:" + hashlib.sha256(public).hexdigest(),
        "public_key": base64.b64encode(public).decode("ascii"),
    }


def authorization(
    arguments: dict,
    issued_at_ms: int = 1000,
    expires_at_ms: int = 10000,
    signer: str = "shift-lead",
    principal: str = WHO,
    contract: str = AIR,
) -> dict:
    body = {
        "schema": authorizations.SCHEMA,
        "principal": principal,
        "contract_id": contract,
        "arguments": arguments,
        "signer": signer,
        "issued_at_ms": issued_at_ms,
        "expires_at_ms": expires_at_ms,
        "reason": "WO-601",
    }
    signed_bytes = authorizations.canonical(body)
    return {
        **body,
        "id": "sha256:" + hashlib.sha256(signed_bytes).hexdigest(),
        "signature": {
            "alg": "Ed25519",
            "key_id": signer_record(signer)["key_id"],
            "value": base64.b64encode(signer_key(signer).sign(signed_bytes)).decode("ascii"),
        },
    }


def request_with(statements=None, given=None, arguments=None) -> dict:
    """A gate request carrying the evidence, shaped as their binding sends it."""
    request = {
        "actor": {"principal": WHO},
        "proposal": {"contract_id": AIR, "arguments": arguments or ARGUMENTS},
        "premises": {"time_ms": 2000, "premises": []},
    }
    if statements is not None:
        request["mandate_statements"] = statements
    if given is not None:
        request["action_authorizations"] = given
    return request


def mandates_block(chain: list[dict], issuers: list[dict], model: str = "holdings") -> dict:
    return {
        "principal": WHO,
        "statements": chain,
        "issuers": issuers,
        "first_seen_ms": {str(s["id"]): s["issued_at_ms"] for s in chain},
        "model": model,
    }


def authorizations_block(given: list[dict], used: list[str] | None = None) -> dict:
    return {
        "principal": WHO,
        "authorizations": given,
        "signers": [signer_record("shift-lead")],
        "used": used or [],
    }


def test_a_mandate_that_holds_is_not_a_refusal():
    grant = statement([AIR, ROTATE], "operator-1", 0)
    block = mandates_block([grant], [issuer_record("operator-1")])
    assert adapter.signed_authority(request_with(block), WHO, AIR, ARGUMENTS, 2000) == (
        True,
        None,
        None,
        None,
        None,
    )


def test_a_withdrawn_mandate_refuses_and_says_ended():
    grant = statement([AIR], "operator-1", 0)
    withdrawn = statement([], "operator-1", 1000, supersedes=grant["id"])
    block = mandates_block([grant, withdrawn], [issuer_record("operator-1")])
    holds, code, _reason, authority_holds, details = adapter.signed_authority(
        request_with(block), WHO, AIR, ARGUMENTS, 2000
    )
    assert (holds, code, authority_holds, details) == (
        False,
        "authority",
        False,
        {"authority": "ended"},
    )


def test_a_contract_never_granted_refuses_and_says_never_held():
    grant = statement([AIR], "operator-1", 0)
    block = mandates_block([grant], [issuer_record("operator-1")])
    assert adapter.signed_authority(request_with(block), WHO, ROTATE, {}, 2000)[4] == {
        "authority": "never_held"
    }


def test_an_incomplete_chain_establishes_nothing():
    dangling = statement([AIR], "operator-1", 0, supersedes="sha256:" + "0" * 64)
    block = mandates_block([dangling], [issuer_record("operator-1")])
    assert adapter.signed_authority(request_with(block), WHO, AIR, ARGUMENTS, 2000)[4] == {
        "authority": "unbound"
    }


def test_a_statement_changed_after_signing_establishes_nothing():
    grant = statement([AIR], "operator-1", 0)
    grant["contracts"] = [AIR, ROTATE]
    block = mandates_block([grant], [issuer_record("operator-1")])
    assert adapter.signed_authority(request_with(block), WHO, AIR, ARGUMENTS, 2000)[0] is False


def test_an_authorization_for_other_values_refuses_and_cites_authority():
    given = authorization(ARGUMENTS)
    other = {"pod": "15", "setpoint_c": 24.0}
    verdict = adapter.signed_authority(
        request_with(given=authorizations_block([given]), arguments=other),
        WHO,
        AIR,
        other,
        2000,
    )
    holds, code, reason, authority_holds, _details = verdict
    assert (holds, code, authority_holds) == (False, "authority", True)
    assert "does not cover these arguments" in reason


def test_a_used_authorization_refuses_as_ended():
    given = authorization(ARGUMENTS)
    verdict = adapter.signed_authority(
        request_with(given=authorizations_block([given], used=[given["id"]])),
        WHO,
        AIR,
        ARGUMENTS,
        2000,
    )
    assert verdict[4] == {"authority": "ended"}


def test_a_request_without_statements_leaves_the_engine_alone():
    assert adapter.signed_authority(request_with(), WHO, AIR, ARGUMENTS, 2000) is None


def test_the_receipt_commits_to_the_evidence_it_decided_on():
    grant = statement([AIR], "operator-1", 0)
    block = mandates_block([grant], [issuer_record("operator-1")])
    built = adapter.nti_request(request_with(block), "2026-11-26T00:00:00Z")
    assert built["input"]["mandate_statements_sha256"] == hashlib.sha256(
        mandates.canonical_json(block)
    ).hexdigest()


@pytest.mark.parametrize("model", ["holdings", "grant_bound"])
def test_both_authorization_models_are_read(model):
    grant = statement([AIR], "operator-1", 0)
    block = mandates_block([grant], [issuer_record("operator-1")], model=model)
    assert adapter.signed_authority(request_with(block), WHO, AIR, ARGUMENTS, 2000)[0] is True


def test_a_withdrawal_seen_before_its_grant_establishes_nothing_until_the_grant_arrives():
    """The ordering rule Stian stated: supersedes decides, first_seen only dates the key.

    A withdrawal that supersedes a grant the site has not yet seen leaves the chain
    incomplete. Incomplete is not "the grant still stands": nothing is established,
    and the step does not run.
    """
    grant = statement([AIR], "operator-1", 0)
    withdrawn = statement([], "operator-1", 1000, supersedes=grant["id"])
    seen = {str(withdrawn["id"]): 1000, str(grant["id"]): 2000}  # the withdrawal first

    incomplete = mandates.current(
        [withdrawn], [issuer_record("operator-1")], WHO, AIR, 3000, seen
    )
    assert (incomplete.established, incomplete.holds) == (False, False)

    complete = mandates.current(
        [withdrawn, grant], [issuer_record("operator-1")], WHO, AIR, 3000, seen
    )
    assert (complete.established, complete.holds, complete.kind) == (True, False, "ended")


def test_the_chain_reads_the_same_presented_backwards():
    grant = statement([AIR], "operator-1", 0)
    withdrawn = statement([], "operator-1", 1000, supersedes=grant["id"])
    seen = {str(withdrawn["id"]): 1000, str(grant["id"]): 2000}
    issuers = [issuer_record("operator-1")]

    forwards = mandates.current([grant, withdrawn], issuers, WHO, AIR, 3000, seen)
    backwards = mandates.current([withdrawn, grant], issuers, WHO, AIR, 3000, seen)
    assert forwards == backwards


def test_two_statements_superseding_one_grant_establish_nothing():
    grant = statement([AIR], "operator-1", 0)
    first = statement([], "operator-1", 1000, supersedes=grant["id"])
    second = statement([ROTATE], "operator-1", 1100, supersedes=grant["id"])
    seen = {str(s["id"]): s["issued_at_ms"] for s in (grant, first, second)}
    finding = mandates.current([grant, first, second], [issuer_record("operator-1")], WHO, AIR,
                               3000, seen)
    assert (finding.established, finding.holds) == (False, False)


def test_first_seen_still_dates_the_key_even_when_supersedes_orders_the_chain():
    """Ordering ignores first_seen; key validity does not. A statement first seen
    before it claims to have been issued does not count, so the earlier grant stands."""
    grant = statement([AIR], "operator-1", 0)
    withdrawn = statement([], "operator-1", 1000, supersedes=grant["id"])
    seen = {str(grant["id"]): 2000, str(withdrawn["id"]): 500}  # seen before it was issued
    finding = mandates.current([grant, withdrawn], [issuer_record("operator-1")], WHO, AIR,
                               3000, seen)
    assert (finding.established, finding.holds) == (True, True)

