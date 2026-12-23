"""Shared fixtures: real keys, real receipts, real verification.

Nothing here mocks the verifier. The tests that exercise verification run
`nti-conformance` as a subprocess, so a failure in this package cannot hide
behind a shared assumption with the code it is checking.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

PACKAGE = Path(__file__).resolve().parents[1]
if str(PACKAGE) not in sys.path:
    sys.path.insert(0, str(PACKAGE))

from nti_domain import authorization, receipts, trust  # noqa: E402


@pytest.fixture(scope="session")
def issuer_key():
    from ube_foundation import PqcKeyPair

    return PqcKeyPair()


@pytest.fixture(scope="session")
def other_key():
    from ube_foundation import PqcKeyPair

    return PqcKeyPair()


@pytest.fixture()
def receipt_for(issuer_key):
    def build(effect=None, receipt_id="rcpt-0001", issued_at="2026-12-20T10:00:00Z", signer_id="org:alpha"):
        effect = effect or {"amount": 2400, "currency": "USD", "order": "ORD-1"}
        return receipts.build(
            action=receipts.action(
                actor=f"agent:worker@org:alpha",
                capability_id="contract:supply",
                capability_token_ref="tok-1",
                effect=effect,
                signer_id=signer_id,
            ),
            decision="Allow",
            observed_status=receipts.observed_status(
                reported_mode="policy_constant",
                reason_code="executed",
                source_id="receiver:org:alpha:tool-host",
                response={"ok": True, "units": 2400},
                recorded_at="2026-12-20T10:00:00Z",
            ),
            signing_key=issuer_key,
            receipt_id=receipt_id,
            issued_at=issued_at,
        )

    return build


@pytest.fixture()
def store_for(issuer_key):
    def build(status="active", revoked_at=None, not_before=None, not_after=None, issuer_id="org:alpha"):
        return trust.validate(
            {
                "schema": trust.SCHEMA,
                "policy_id": "org:beta:accepted-issuers:2026-12",
                "issuers": [
                    {
                        "issuer_id": issuer_id,
                        "keys": [
                            {
                                "key_id": receipts.key_id_of(issuer_key),
                                "public_key": issuer_key.public_key_hex(),
                                "not_before": not_before,
                                "not_after": not_after,
                                "status": status,
                                "revoked_at": revoked_at,
                                "superseded_by": None,
                            }
                        ],
                    }
                ],
            }
        )

    return build


@pytest.fixture(scope="session")
def authoriser():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    key = Ed25519PrivateKey.generate()
    from cryptography.hazmat.primitives import serialization

    public = key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    )
    return key, public


@pytest.fixture()
def signed_authorization(authoriser):
    key, public = authoriser

    def build(arguments, principal="agent:worker@org:alpha", contract_id="contract:supply",
              issued_at_ms=1000, expires_at_ms=99999999999999, signer_name="org:beta:approver"):
        return authorization.sign_authorization(
            principal=principal,
            contract_id=contract_id,
            arguments=arguments,
            signer_name=signer_name,
            signer_key=key,
            signer_public=public,
            issued_at_ms=issued_at_ms,
            expires_at_ms=expires_at_ms,
            reason="PO-4471",
        )

    return build


@pytest.fixture()
def signer_list(authoriser):
    _, public = authoriser
    return [authorization.signer_entry("org:beta:approver", public)]
