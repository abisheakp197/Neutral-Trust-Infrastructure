"""NTI in 60 seconds. Verified against ube-foundation 0.4.2.

    pip install ube-foundation
    python quickstart.py
"""
import json

from ube_foundation import PqcKeyPair, TokenBuilder, TrustEngine


def main() -> None:
    # 1) Policy decision: allow a granted capability, deny anything else.
    engine = TrustEngine()
    engine.grant("agent_finance", "transfer_funds")

    request = {
        "id": "tx-1",
        "actor": "agent_finance",
        "capability": "transfer_funds",
        "action": "execute",
        "input": {"amount": 500},
        "signature": None, "pqc_signature": None, "public_key": None,
        "pqc_public_key": None, "token": None, "identity_claim": None,
    }
    print("allowed  ->", json.loads(engine.evaluate(json.dumps(request))))
    # {'decision': 'Allow', 'reason': 'granted'}

    # 2) Post-quantum signature (CRYSTALS-Dilithium5).
    pqc = PqcKeyPair()
    sig = pqc.sign(b"Authorize Trade")
    print("dilithium5 verify ->", pqc.verify(b"Authorize Trade", sig))  # True

    # 3) Least-privilege capability token with caveats.
    token = TokenBuilder("tok-1", "agent_finance", "transfer_funds")
    token.expires("2027-01-01T00:00:00Z")
    token.max_executions(1)
    token.value_limit(1000, "USD")
    print("caveats  ->", token.build_json())


if __name__ == "__main__":
    main()
