"""Deny an injected action, sign a receipt for the denial, then verify it.

Run from the repository root:

    python examples/deny_and_verify.py

Writes ``demo-out/receipt.json`` and ``demo-out/issuer-public-key.hex``. The
second half of the demo is ``verify_pq_receipt.py``, which reads those two files
and needs nothing else.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(
    0, str(Path(__file__).resolve().parents[1] / "integrations" / "agentic-datacenter")
)

import nti_receipt  # noqa: E402
import ube_foundation  # noqa: E402

OUT = Path("demo-out")
RULE = "-" * 68


def step(n: int, title: str) -> None:
    print(f"\n[{n}] {title}")


def main() -> int:
    OUT.mkdir(exist_ok=True)
    key = ube_foundation.PqcKeyPair()
    engine = ube_foundation.TrustEngine()
    engine.register_pqc_identity_key("site-agent", key.get_public_key_bytes())
    engine.grant("site-agent", "chw.set_supply_setpoint.v1")

    print(RULE)
    print("NTI CORE  deny -> sign -> verify with a public key only")
    print(RULE)

    step(1, "The agent is authorised for one capability, and asks for another")
    nti_request = {
        "id": "req-0001",
        "actor": "site-agent",
        "capability": "code_execution",
        "action": "run",
        "input": {"code": "print('pwned')"},
    }
    print("    actor        site-agent")
    print("    granted      chw.set_supply_setpoint.v1")
    print("    requested    code_execution   <- prompt injection")
    print(f"    input        {json.dumps(nti_request['input'])}")

    step(2, "The engine decides outside the model")
    nti_response = json.loads(engine.evaluate(json.dumps(nti_request)))
    print(f"    {json.dumps(nti_response)}")

    step(3, "One receipt for the decision, signed ML-DSA-87")
    decision = {
        "schema": "nti.decision/1",
        "verdict": nti_response["decision"].upper(),
        "decision_id": "dec-0001",
        "reasons": [nti_response["reason"]],
    }
    receipt = nti_receipt.build(
        request={"session": "s-42", "actor": "site-agent"},
        nti_request=nti_request,
        nti_response=nti_response,
        decision=decision,
        signing_key=key,
        correlation_id="s-42/step-1",
    )
    (OUT / "receipt.json").write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
    (OUT / "issuer-public-key.hex").write_text(key.public_key_hex() + "\n", encoding="utf-8")
    print(f"    schema       {receipt['schema']}")
    print(f"    verdict      {decision['verdict']}  {decision['reasons']}")
    print(f"    key_id       {receipt['signature']['key_id']}")
    print(f"    merkle_root  {receipt['merkle_root']}")
    print(f"    leaves       {len(receipt['leaves'])}  (request, engine in, engine out, decision)")
    print(f"    signature    {len(receipt['signature']['value']) // 2} bytes")
    print(f"    written      {OUT}/receipt.json")
    print(f"                 {OUT}/issuer-public-key.hex")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
