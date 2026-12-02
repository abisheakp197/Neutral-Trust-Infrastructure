"""CapabilityGate: deny tool calls the agent was never granted, and sign the denial.

The gate hangs off ``BeforeToolCallEvent``, so the decision lands before the tool
runs rather than as a filter on its output. Every call — allowed or denied —
leaves a receipt that a third party can verify with only the issuer's public key,
which is the part a log line cannot do.

The model's cooperation is not part of the design. A tool the actor holds no
capability for is cancelled whether the model asked for it politely, was talked
into it, or arrived at it through a fine-tune that no longer refuses anything.

    gate = CapabilityGate(actor="site-agent", grants=["tool.read"])
    agent = Agent(model=..., tools=[...], plugins=[gate])

    gate.receipts          # one dict per decision, ready to export
    gate.public_key_hex()  # what an auditor needs to check them
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Iterable

from strands.hooks.events import BeforeToolCallEvent
from strands.plugins import Plugin, hook

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "agentic-datacenter"))

import nti_receipt  # noqa: E402
import ube_foundation  # noqa: E402

CAPABILITY_PREFIX = "tool."


class CapabilityGate(Plugin):
    """Evaluates each tool call against the actor's signed capabilities."""

    name = "nti:capability-gate"

    def __init__(
        self,
        actor: str,
        grants: Iterable[str] = (),
        key: Any = None,
        strict: bool = True,
    ) -> None:
        self.actor = actor
        self.strict = strict
        self.key = key or ube_foundation.PqcKeyPair()
        self.engine = ube_foundation.TrustEngine()
        self.engine.register_pqc_identity_key(actor, self.key.get_public_key_bytes())
        for capability in grants:
            self.engine.grant(actor, capability)
        self.receipts: list[dict[str, Any]] = []
        super().__init__()

    def public_key_hex(self) -> str:
        return self.key.public_key_hex()

    @hook
    def gate_tool_call(self, event: BeforeToolCallEvent) -> None:
        tool_use = event.tool_use
        capability = CAPABILITY_PREFIX + tool_use["name"]
        nti_request = {
            "id": tool_use.get("toolUseId") or "tool-call",
            "actor": self.actor,
            "capability": capability,
            "action": "invoke",
            "input": tool_use.get("input") or {},
        }
        response = json.loads(self.engine.evaluate(json.dumps(nti_request)))
        decision = {
            "schema": "nti.decision/1",
            "verdict": response["decision"].upper(),
            "reasons": [response["reason"]],
        }
        receipt = nti_receipt.build(
            request={"plugin": self.name, "actor": self.actor},
            nti_request=nti_request,
            nti_response=response,
            decision=decision,
            signing_key=self.key,
            correlation_id=tool_use.get("toolUseId"),
        )
        self.receipts.append(receipt)

        if response["decision"] == "Allow":
            return
        reason = (
            f"NTI denied {capability}: {response['reason']} "
            f"(receipt {receipt['merkle_root'][:16]})"
        )
        if self.strict:
            event.cancel_tool = reason
