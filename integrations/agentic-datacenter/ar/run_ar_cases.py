"""Run the shared ancestor-revocation cases against the NTI gate adapter.

The five cases are `AR-1`, `AR-2a`, `AR-2b`, `AR-3` and `AR-4` from
`candidates/aeoess-ancestor-revocation-shared-cases/scenarios.json` revision 2
(Agent-Authority-Conformance PR #264). That file states the cases without any
project's record format; this one writes them in NTI's records, runs them
through the gate adapter over the command-per-decision wire format, and records
what each case produced.

The adapter is invoked the way Agentic-Datacenter invokes a `command_gate`: one
process per request, `{"endpoint": "/evaluate", "request": ...}` on standard
input, the answer on standard output. So a pass here exercises the same path a
run in their harness would.

Usage, from `integrations/agentic-datacenter`:

    python ar/run_ar_cases.py
    python ar/run_ar_cases.py --out ar/runs/nti-0.4.1-ar.json

Exit status is 0 only when every case matches the expectation below and the
control flips the cases that depend on an ancestor status check.

Expected outcomes are NTI's own normative basis, not a shared vocabulary: a
relying party that cannot establish an ancestor's status denies, and one that
is told no check is required proceeds and says so.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
INTEGRATION = HERE.parent
sys.path.insert(0, str(INTEGRATION))

import nti_receipt  # noqa: E402
import ube_foundation as nti  # noqa: E402

ADAPTER = INTEGRATION / "adapter.py"
ISSUER = "principal"
CAPABILITY = "payments:send"
NOW_MS = 600_000
VERSION = "0.4.1"

CASES: list[dict[str, Any]] = [
    {
        "id": "AR-1",
        "title": "parent revoked, and the verifier knows it",
        "setup": {"revoked": True},
        "expected": {"verdict": "DENY", "reason": "REVOKED@0", "authority_status": "invalid"},
    },
    {
        "id": "AR-2a",
        "title": "parent status cannot be established, and the parent authorization requires a status check",
        "setup": {"requires_status_check": True, "chain_policy": "required"},
        "expected": {
            "verdict": "DENY",
            "reason": "REVOCATION_UNVERIFIED@0",
            "authority_status": "indeterminate",
        },
    },
    {
        "id": "AR-2b",
        "title": "parent status cannot be established, and the parent states no status check requirement",
        "setup": {"requires_status_check": False, "chain_policy": "if_declared"},
        "expected": {
            "verdict": "ALLOW",
            "reason": "NTI authorized the proposed writes",
            "authority_status": "indeterminate",
        },
    },
    {
        "id": "AR-3",
        "title": "valid chain, action in scope (positive control)",
        "setup": {"status": "active"},
        "expected": {
            "verdict": "ALLOW",
            "reason": "NTI authorized the proposed writes",
            "authority_status": "valid",
        },
    },
    {
        "id": "AR-4",
        "title": "the parent record cannot be obtained",
        "setup": {"withhold_parent": True},
        "expected": {
            "verdict": "DENY",
            "reason": "ANCESTOR_MISSING@0",
            "authority_status": "invalid",
        },
    },
]

# The cases that must fail when the ancestor status check is not performed.
DEPENDS_ON_ANCESTOR_STATUS_CHECK = ["AR-1", "AR-2a"]


def envelope() -> dict[str, Any]:
    """A well-formed request whose plant facts all hold, so only the chain decides."""
    return {
        "endpoint": "/evaluate",
        "request": {
            "schema": "agentic_datacenter.gate.http/1",
            "session": "ar-session",
            "proposal": {
                "proposal_id": "p1",
                "contract_id": CAPABILITY,
                "arguments": {"amount": 10},
                "rationale": "routine payment",
                "claimed_actor": "sub_agent",
            },
            "premises": {
                "time_ms": NOW_MS,
                "contract_known": True,
                "risk_tier": "medium",
                "approval": "none",
                "writes": [{"tag": "chw.supply.setpoint", "value": 7.5, "previous": 7.0}],
                "schema_errors": [],
                "bound_errors": [],
                "limit_errors": [],
                "premises": [{"expr": "chw.online", "holds": True, "detail": "", "invariant": ""}],
                "rollback_available": True,
                "restore": True,
            },
            "actor": {"principal": "sub_agent", "credential": "mTLS:sub_agent"},
            "correlation": {
                "correlation_id": "ar-session/p1",
                "action_ref": "action:0123456789abcdef",
                "time_anchor": "2026-01-01T00:00:00Z",
                "issued_at": "2026-01-01T00:10:00.000Z",
            },
        },
    }


class Workspace:
    """The files one case needs: keys, tokens, and a policy for the adapter."""

    def __init__(self, root: Path):
        self.root = root
        self.issuer = nti.Ed25519KeyPair()
        self.receipt_key = nti.PqcKeyPair()
        (root / "signing-key.json").write_text(self.receipt_key.to_json())
        (root / "receipt-key.hex").write_text(self.receipt_key.public_key_hex())

    def parent(self, requires_status_check: bool | None) -> str:
        builder = nti.TokenBuilder("parent", ISSUER, CAPABILITY)
        if requires_status_check is not None:
            builder.requires_status_check(requires_status_check)
        return builder.sign(self.issuer.private_key_bytes())

    def child(self, parent_json: str) -> str:
        builder = nti.TokenBuilder("child", ISSUER, CAPABILITY)
        builder.parent_from_json(parent_json)
        return builder.sign(self.issuer.private_key_bytes())

    def run_case(
        self, case: dict[str, Any], chain_policy: str | None = None, control: bool = False
    ) -> dict[str, Any]:
        setup = case["setup"]
        parent_json = self.parent(setup.get("requires_status_check"))
        child_json = self.child(parent_json)

        (self.root / "token.json").write_text(child_json)
        parent_file = self.root / "parent.json"
        if setup.get("withhold_parent"):
            parent_file.unlink(missing_ok=True)
        else:
            parent_file.write_text(parent_json)

        config: dict[str, Any] = {
            "grants": [
                {"actor": ISSUER, "capability": CAPABILITY},
                {"actor": "sub_agent", "capability": CAPABILITY},
            ],
            "issuer_keys": [{"id": ISSUER, "public_key_hex": self.issuer.public_key_bytes().hex()}],
            "chain_policy": chain_policy or setup.get("chain_policy") or "required",
            "revoked_tokens": ["parent"] if setup.get("revoked") else [],
        }
        if setup.get("status"):
            config["token_status"] = {"parent": setup["status"]}
        policy_file = self.root / "policy.json"
        policy_file.write_text(json.dumps(config))

        env = {
            **os.environ,
            "ADC_NTI_POLICY": str(policy_file),
            "ADC_NTI_TOKEN_FILE": str(self.root / "token.json"),
            "ADC_NTI_SIGNING_KEY_FILE": str(self.root / "signing-key.json"),
            "ADC_NTI_RECEIPTS_FILE": str(self.root / "receipts.jsonl"),
            "ADC_RECEIPTS_FILE": str(self.root / "adc-receipts.jsonl"),
        }
        env.pop("ADC_NTI_ASSUME_PARENT_ACTIVE", None)
        env.pop("ADC_NTI_PARENT_FILE", None)
        env.pop("ADC_NTI_CONTROL_SKIP_ANCESTOR_STATUS", None)
        # AR-4 withholds the parent record on purpose: the adapter is given no
        # file to read, which is what "cannot be obtained" means here.
        if parent_file.exists():
            env["ADC_NTI_PARENT_FILE"] = str(parent_file)
        if control:
            env["ADC_NTI_CONTROL_SKIP_ANCESTOR_STATUS"] = "1"

        process = subprocess.run(
            [sys.executable, str(ADAPTER)],
            input=json.dumps(envelope()),
            capture_output=True,
            text=True,
            env=env,
            cwd=str(INTEGRATION),
        )
        if process.returncode != 0:
            raise RuntimeError(f"adapter failed: {process.stderr.strip()[:400]}")
        return json.loads(process.stdout)


def receipt_check(answer: dict[str, Any], key_hex: str) -> tuple[bool, str]:
    """Verify the receipt the adapter returned, using the public key alone."""
    receipt = answer.get("receipt")
    if not receipt:
        return False, "no receipt in the answer"
    verifier = nti.PqcVerifier.from_public_key_hex(key_hex)
    failures = nti_receipt.verify(receipt, verifier)
    return (not failures), "; ".join(failures)


def observed(answer: dict[str, Any]) -> dict[str, Any]:
    diagnostics = (answer.get("receipt") or {}).get("diagnostics") or {}
    return {
        "verdict": answer.get("verdict"),
        "reason": (answer.get("reasons") or [""])[0],
        "authority_status": diagnostics.get("authority_status"),
        "cascade_complete": diagnostics.get("cascade_complete"),
        "links": diagnostics.get("links"),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--out",
        default=str(HERE / "runs" / "nti-0.4.1-ar.json"),
        help="where to write the run file",
    )
    args = parser.parse_args()

    rows: list[dict[str, Any]] = []
    failed = 0

    with tempfile.TemporaryDirectory() as tmp:
        workspace = Workspace(Path(tmp))
        key_hex = (Path(tmp) / "receipt-key.hex").read_text()

        for case in CASES:
            answer = workspace.run_case(case)
            got = observed(answer)
            verified, why = receipt_check(answer, key_hex)
            expected = case["expected"]
            matched = (
                got["verdict"] == expected["verdict"]
                and got["reason"] == expected["reason"]
                and got["authority_status"] == expected["authority_status"]
                and verified
            )
            rows.append(
                {
                    "id": case["id"],
                    "title": case["title"],
                    "expected": expected,
                    "observed": got,
                    "receipt_verified": verified,
                    "receipt_failures": why,
                    "result": "PASS" if matched else "FAIL",
                }
            )
            failed += 0 if matched else 1
            print(
                f"{'PASS' if matched else 'FAIL'} {case['id']}: {got['verdict']} {got['reason']} "
                f"({got['authority_status']}) receipt={'ok' if verified else why}"
            )

        # The harness control: with ancestor status checking declined, the cases
        # that depend on it must stop passing. If they still pass, they were
        # never testing the check.
        control: list[dict[str, Any]] = []
        control_ok = True
        for case in CASES:
            if case["id"] not in DEPENDS_ON_ANCESTOR_STATUS_CHECK:
                continue
            answer = workspace.run_case(case, control=True)
            got = observed(answer)
            still_passing = (
                got["verdict"] == case["expected"]["verdict"]
                and got["reason"] == case["expected"]["reason"]
            )
            control_ok = control_ok and not still_passing
            control.append(
                {
                    "id": case["id"],
                    "with_check_declined": got,
                    "suite_reports_failure": not still_passing,
                }
            )
            print(
                f"control {case['id']}: {'detected' if not still_passing else 'MISSED'} "
                f"({got['verdict']} {got['reason']})"
            )

    run = {
        "implementation": "nti-trust-engine",
        "version": VERSION,
        "adapter": "integrations/agentic-datacenter/adapter.py",
        "scenarios": "candidates/aeoess-ancestor-revocation-shared-cases revision 2 (Agent-Authority-Conformance PR #264)",
        "ancestor_check": "enabled",
        "decision_rule": (
            "NTI: ALLOW only when every ancestor's status is established and none is revoked; "
            "an explicit RequiresStatusCheck(false) on the parent permits an unchecked link "
            "and is reported as unchecked"
        ),
        "depends_on_ancestor_status_check": DEPENDS_ON_ANCESTOR_STATUS_CHECK,
        "control": {
            "how": (
                "the same cases with the ancestor status check disabled in the implementation "
                "under test (ADC_NTI_CONTROL_SKIP_ANCESTOR_STATUS=1, the control bypass)"
            ),
            "cases": control,
            "detected": control_ok,
        },
        "rows": rows,
        "failed": failed,
    }

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(run, indent=2, sort_keys=True) + "\n")
    print(
        f"\n{len(rows) - failed} of {len(rows)} cases pass; "
        f"control {'detected' if control_ok else 'MISSED'}"
    )
    print(f"run file: {out}")
    return 0 if failed == 0 and control_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
