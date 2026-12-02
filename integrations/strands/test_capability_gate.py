"""A denied tool call must be cancelled before it runs, and the denial must verify."""

from __future__ import annotations

import pytest

import ube_foundation
from strands.hooks.events import BeforeToolCallEvent

import nti_receipt
from capability_gate import CapabilityGate


def call(gate: CapabilityGate, tool: str, **kwargs) -> BeforeToolCallEvent:
    event = BeforeToolCallEvent(
        agent=None,
        selected_tool=None,
        tool_use={"name": tool, "input": kwargs, "toolUseId": f"call-{tool}"},
        invocation_state={},
    )
    gate.gate_tool_call(event)
    return event


def test_ungranted_tool_is_cancelled_with_the_receipt_root() -> None:
    gate = CapabilityGate(actor="site-agent", grants=["tool.read"])
    event = call(gate, "shell", command="rm -rf /")

    assert event.cancel_tool
    assert "NTI denied tool.shell" in event.cancel_tool
    assert gate.receipts[-1]["merkle_root"][:16] in event.cancel_tool


def test_granted_tool_is_not_cancelled() -> None:
    gate = CapabilityGate(actor="site-agent", grants=["tool.read"])
    assert not call(gate, "read", path="AGENTS.md").cancel_tool


def test_every_decision_leaves_a_verifiable_receipt() -> None:
    gate = CapabilityGate(actor="site-agent", grants=["tool.read"])
    call(gate, "read", path="AGENTS.md")
    call(gate, "shell", command="rm -rf /")

    verifier = ube_foundation.PqcVerifier.from_public_key_hex(gate.public_key_hex())
    assert [nti_receipt.verify(r, verifier) for r in gate.receipts] == [[], []]
    assert [r["decision"]["verdict"] for r in gate.receipts] == ["ALLOW", "DENY"]


def test_a_denial_cannot_be_edited_into_an_allow() -> None:
    gate = CapabilityGate(actor="site-agent", grants=[])
    call(gate, "shell", command="rm -rf /")

    forged = gate.receipts[-1]
    forged["decision"]["verdict"] = "ALLOW"
    verifier = ube_foundation.PqcVerifier.from_public_key_hex(gate.public_key_hex())

    assert nti_receipt.verify(forged, verifier) != []


def test_non_strict_mode_records_without_cancelling() -> None:
    gate = CapabilityGate(actor="site-agent", grants=[], strict=False)
    event = call(gate, "shell", command="rm -rf /")

    assert not event.cancel_tool
    assert gate.receipts[-1]["decision"]["verdict"] == "DENY"
