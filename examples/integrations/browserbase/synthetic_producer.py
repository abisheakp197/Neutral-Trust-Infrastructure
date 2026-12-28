#!/usr/bin/env python3
"""Deterministic, explicitly synthetic browser-session evidence producer.

Every byte this file produces is a local fixture. No Browserbase account, API
key, SDK, or network call is involved, and every generated object says so in a
`synthetic` member and in its provenance block.

    python synthetic_producer.py --out run/synthetic

The output is three documents:

    evidence.json             normalized browser evidence (nti.browser-evidence/1)
    identity.json             a synthetic agent identity
    delegation.unsigned.json  a synthetic delegation, not yet signed

`produce.py` signs that delegation and binds the evidence to an NTI receipt.
This file only invents the harmless example.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from nti_conformance.canonical import canonical_bytes, sha256_hex

HERE = Path(__file__).resolve().parent

EVIDENCE_SCHEMA = "nti.browser-evidence/1"
IDENTITY_SCHEMA = "example.browserbase.synthetic-identity/1"

ORG = "org:nti-reference-harness"
PLANNER_ACTOR = "agent:browser-task-planner@org:nti-reference-harness"
AGENT_ACTOR = "agent:browser-runner@org:nti-reference-harness"
OTHER_AGENT_ACTOR = "agent:other-runner@org:nti-reference-harness"
APPROVER = "org:nti-reference-harness:task-approver"

CAPABILITY_ID = "browser:observe"
OPERATION = "observe_page"
TASK_ID = "task-synthetic-0001"
DELEGATION_ID = "dlg-browserbase-synthetic-0001"
RECEIPT_ID = "rcpt-browserbase-synthetic-0001"
EVIDENCE_ID = "ev-synthetic-browserbase-0001"
SESSION_ID = "synthetic-session-0001"
URL = "https://example.test/synthetic-portal"

# Fixed instants, so two runs produce the same evidence and the receiver's
# clock-dependent cases can be tested without waiting.
NOW_MS = 1766400000000            # 2026-12-22T08:00:00Z
ISSUED_MS = NOW_MS - 60_000
EXPIRES_MS = NOW_MS + 3_600_000
ISSUED_AT = "2026-12-22T08:01:00Z"
RECORDED_AT = "2026-12-22T08:01:00Z"
LATER_MS = NOW_MS + 7_200_000     # after delegation and authorisation expiry

TASK_EFFECT = {
    "task_id": TASK_ID,
    "operation": OPERATION,
    "url": URL,
    "units": 1,
    "max_pages": 1,
}

SYNTHETIC_STATEMENT = (
    "Synthetic fixture generated locally by examples/integrations/browserbase. "
    "Not produced by Browserbase. No Browserbase account, API key, SDK, or API "
    "call was used."
)


def provenance_block() -> dict:
    return {
        "data_origin": "synthetic",
        "synthetic": True,
        "provider": "none",
        "provider_claimed": None,
        "provider_statement": SYNTHETIC_STATEMENT,
        "browserbase_session": False,
        "producer": ORG,
        "component": "examples/integrations/browserbase/synthetic_producer.py",
        "acquisition_method": "local deterministic fixture (no network)",
        "source_authenticity": "not_applicable_synthetic",
        "authenticity_note": (
            "There is no upstream provider to authenticate. The evidence is invented "
            "locally and labelled synthetic."
        ),
    }


def evidence_document() -> dict:
    """Return the deterministic normalized evidence bundle.

    Every evidence item carries its own `synthetic: true` marker. The content
    and events digests are declared here, and the NTI adapter recomputes them
    before building a receipt.
    """
    content = {
        "synthetic": True,
        "url": URL,
        "title": "Synthetic Browser Reference Page",
        "text": (
            "This synthetic page exists only to demonstrate how NTI binds browser "
            "execution evidence to agent identity, delegated authority and a "
            "verifiable receipt. It was not fetched from the internet and was not "
            "produced by Browserbase."
        ),
        "status_code": 200,
    }
    events = [
        {
            "seq": 1,
            "type": "session.created",
            "at": "2026-12-22T08:00:00Z",
            "synthetic": True,
            "source": "synthetic",
            "detail": {
                "session_id": SESSION_ID,
                "browser": "synthetic-browser/1",
                "note": "local fixture; no Browserbase session was created",
            },
        },
        {
            "seq": 2,
            "type": "navigation.requested",
            "at": "2026-12-22T08:00:01Z",
            "synthetic": True,
            "source": "synthetic",
            "detail": {"url": URL},
        },
        {
            "seq": 3,
            "type": "page.observed",
            "at": "2026-12-22T08:00:02Z",
            "synthetic": True,
            "source": "synthetic",
            "detail": {"title": content["title"], "status_code": 200},
        },
        {
            "seq": 4,
            "type": "session.closed",
            "at": "2026-12-22T08:00:03Z",
            "synthetic": True,
            "source": "synthetic",
            "detail": {"reason": "completed"},
        },
    ]
    document = {
        "schema": EVIDENCE_SCHEMA,
        "evidence_id": EVIDENCE_ID,
        "synthetic": True,
        "provenance": provenance_block(),
        "session": {
            "synthetic": True,
            "session_id": SESSION_ID,
            "origin": "synthetic",
            "started_at": "2026-12-22T08:00:00Z",
            "ended_at": "2026-12-22T08:00:03Z",
            "browser": "synthetic-browser/1",
            "note": "synthetic session identifier, not a Browserbase session ID",
        },
        "task": {
            "synthetic": True,
            "task_id": TASK_ID,
            "operation": OPERATION,
            "capability_id": CAPABILITY_ID,
            "url": URL,
            "effect": dict(TASK_EFFECT),
        },
        "events": events,
        "content": content,
        "digests": {
            "content_sha256": sha256_hex(canonical_bytes(content)),
            "events_sha256": sha256_hex(canonical_bytes(events)),
        },
        "metadata": {
            "synthetic": True,
            "event_count": len(events),
            "schema_version": 1,
            "statement": SYNTHETIC_STATEMENT,
            "limits": "One synthetic page observation. No authentication, forms, purchases or real sites.",
        },
    }
    return document


def identity_document(actor: str = AGENT_ACTOR, operator: str = ORG) -> dict:
    return {
        "schema": IDENTITY_SCHEMA,
        "synthetic": True,
        "data_origin": "synthetic",
        "actor": actor,
        "operator": operator,
        "display_name": "Synthetic browser runner",
        "statement": SYNTHETIC_STATEMENT,
    }


def delegation_document(
    *,
    delegation_id: str = DELEGATION_ID,
    delegate: str = AGENT_ACTOR,
    delegator: str = PLANNER_ACTOR,
    effect: dict | None = None,
    issued_at_ms: int = ISSUED_MS,
    expires_at_ms: int = EXPIRES_MS,
    authorization_id: str | None = None,
) -> dict:
    """An unsigned `nti.delegation/1` document for the synthetic task."""
    from nti_domain import receipts

    effect = dict(TASK_EFFECT if effect is None else effect)
    return {
        "schema": "nti.delegation/1",
        "delegation_id": delegation_id,
        "parent_delegation_id": None,
        "delegator": delegator,
        "delegate": delegate,
        "scope": {
            "contract_id": CAPABILITY_ID,
            "operations": [OPERATION],
            "max_units": 1,
        },
        "expected_effect": effect,
        "expected_effect_digest": receipts.digest_of_effect(effect),
        "authorization_id": authorization_id,
        "issued_at_ms": issued_at_ms,
        "expires_at_ms": expires_at_ms,
    }


def write_json(path: Path, payload: dict) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", default=str(HERE / "run" / "synthetic"))
    args = parser.parse_args(argv)

    out = Path(args.out)
    evidence = evidence_document()
    identity = identity_document()
    delegation = delegation_document()

    write_json(out / "evidence.json", evidence)
    write_json(out / "identity.json", identity)
    write_json(out / "delegation.unsigned.json", delegation)

    print("synthetic browser evidence written")
    print(f"  out           : {out}")
    print(f"  data origin   : {evidence['provenance']['data_origin']}")
    print(f"  provider      : {evidence['provenance']['provider']} (no Browserbase call)")
    print(f"  session id    : {evidence['session']['session_id']} (synthetic)")
    print(f"  events        : {len(evidence['events'])} (all synthetic)")
    print(f"  content digest: {evidence['digests']['content_sha256']}")
    print("  note          : not produced by Browserbase")
    return 0


if __name__ == "__main__":
    sys.exit(main())
