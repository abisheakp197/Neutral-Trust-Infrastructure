"""Post-quantum authority: ML-DSA-87 authorisations, and a policy that insists on them.

The action-authorisation ADR names Ed25519. This repository now also accepts an
ML-DSA-87 authorisation, as an extension rather than as the ADR, and a receiver
can refuse the classical one. Both halves are exercised here: a genuine Ed25519
authorisation still binds, and the same document is refused when the receiver
requires post-quantum authority.
"""

from __future__ import annotations

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from ube_foundation import PqcKeyPair

from nti_domain import authorization

COMMON = dict(
    principal="agent-1",
    contract_id="pod.set_supply_air_setpoint.v1",
    arguments={"pod": "15", "setpoint_c": 21.0},
    signer_name="shift-lead",
    issued_at_ms=1000,
    expires_at_ms=10_000,
)
NOW = 2000


def ed25519_pair():
    key = Ed25519PrivateKey.generate()
    return key, key.public_key().public_bytes_raw()


def check(documents, signers, *, require_post_quantum):
    return authorization.check(
        authorizations_presented=documents,
        signers=signers,
        principal=COMMON["principal"],
        contract_id=COMMON["contract_id"],
        arguments=COMMON["arguments"],
        now_ms=NOW,
        require_post_quantum=require_post_quantum,
    )


def test_a_post_quantum_authorisation_binds():
    key = PqcKeyPair()
    document = authorization.sign_authorization(
        **COMMON, signer_key=key, algorithm="ML-DSA-87"
    )
    signers = [authorization.signer_entry(
        "shift-lead", algorithm="ML-DSA-87", public_key_hex=key.public_key_hex()
    )]
    binding = check([document], signers, require_post_quantum=True)
    assert binding.holds
    assert binding.why == authorization.PRESENT_AND_BOUND


def test_a_classical_authorisation_is_refused_when_policy_requires_post_quantum():
    key, public = ed25519_pair()
    document = authorization.sign_authorization(**COMMON, signer_key=key, signer_public=public)
    signers = [authorization.signer_entry("shift-lead", public)]
    binding = check([document], signers, require_post_quantum=True)
    assert not binding.holds
    assert binding.why == authorization.NOT_POST_QUANTUM
    # The signature is genuine; the refusal is policy, so it is a FAIL, not an unknown.
    assert binding.verdict == "FAIL"


def test_the_same_classical_authorisation_binds_without_that_policy():
    key, public = ed25519_pair()
    document = authorization.sign_authorization(**COMMON, signer_key=key, signer_public=public)
    signers = [authorization.signer_entry("shift-lead", public)]
    assert check([document], signers, require_post_quantum=False).holds


def test_a_tampered_post_quantum_authorisation_is_unsigned_not_bound():
    key = PqcKeyPair()
    document = authorization.sign_authorization(
        **COMMON, signer_key=key, algorithm="ML-DSA-87"
    )
    signers = [authorization.signer_entry(
        "shift-lead", algorithm="ML-DSA-87", public_key_hex=key.public_key_hex()
    )]
    widened = {**document, "arguments": {"pod": "15", "setpoint_c": 30.0}}
    binding = check([widened], signers, require_post_quantum=True)
    assert not binding.holds
    assert binding.why in (authorization.NOT_SIGNED, authorization.OTHER_ACTION)


def test_an_ml_dsa_signer_entry_without_a_key_is_a_clear_error():
    with pytest.raises(ValueError, match="public_key_hex"):
        authorization.signer_entry("shift-lead", algorithm="ML-DSA-87")
