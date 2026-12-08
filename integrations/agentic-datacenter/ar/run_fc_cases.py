"""Run the freshness and completeness cases against the NTI gate adapter.

Two cases that the ancestor-revocation cases do not reach, written from the
Agent Authorization Envelope draft and answered by NTI's own engine:

- `FC-1` freshness: every statement of the chain is present, every signature
  verifies and the chain is sound. The site's status answer for the root is
  `stale`, so the evidence is complete and out of date. Authority is not
  established, and the refusal says which link and that the check was made.
- `FC-2` completeness: every status answer is current and `active`, and one
  link of the chain is absent. Authority is not established, and the fresh
  answer for the links the site does hold does not close the gap.

Both are paired with the repair that flips them: FC-1 with the same statements
and a current answer for the root, FC-2 with the missing link supplied. A case
that still fails when its repair is applied is not measuring what it claims.

The AAE draft is `draft-kroehl-agentic-trust-aae-02` (6 September 2026,
sha256 `08e202ec...a473b4c`). FC-1 rests on §2.4 ("The members defined above
bound the authorization in time; they do not make it fresh"), §7.1 (a relying
party must establish freshness by its own means) and §9 (freshness and
condition liveness are deferred, so a check not performed is reported rather
than rounded up). FC-2 rests on §7.5: a descendant whose status could not be
established is *unknown*, "and a relying party MUST treat unknown as invalid
here"; an implementation that bounds its propagation "reports an incomplete
cascade as such; it does not report a complete one". Neither case asks the AAE
draft to adopt NTI's vocabulary: they ask whether NTI denies when a complete
set is stale and when a fresh set is incomplete, and whether it says which.

The adapter is invoked the way Agentic-Datacenter invokes a `command_gate`: one
process per request, `{"endpoint": "/evaluate", "request": ...}` on standard
input, the answer on standard output.

Usage, from `integrations/agentic-datacenter`:

    python ar/run_fc_cases.py
    python ar/run_fc_cases.py --out ar/runs/nti-0.5.0-fc.json

Exit status is 0 only when both cases match the expectation below, both
repairs flip them, and the conformance control (the same cases with the
ancestor status check declined) makes them stop passing.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
from importlib.metadata import version as installed_version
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
VERSION = "0.5.0"
CORRELATION_ID = "fc-session/p1"

AAE_DRAFT = {
    "document": "draft-kroehl-agentic-trust-aae-02",
    "title": "Agent Authorization Envelope (AAE)",
    "dated": "2026-09-06",
    "sha256": "08e202ecc06d245b287e60591098c22d8af480fc88cb455defc9e7612a473b4c",
    "sections": {
        "FC-1": "§2.4 validity; §7.1 freshness by the relying party; §9 deferred",
        "FC-2": "§7.5 delegation revocation and the incomplete cascade",
    },
}

CASES: list[dict[str, Any]] = [
    {
        "id": "FC-1",
        "title": "every statement present, and the status answer for the root is stale",
        "setup": {
            "links": ["root", "middle"],
            "status": {"middle": "active", "root": "stale"},
        },
        "expected": {
            "verdict": "DENY",
            "reason": "REVOCATION_UNVERIFIED@1",
            "authority_status": "indeterminate",
            "authority": "unbound",
            "cascade_complete": True,
            "links": 3,
            "stale_link": {"token_id": "root", "status_check_attempted": True},
        },
        "repair": {"status": {"middle": "active", "root": "active"}},
    },
    {
        "id": "FC-2",
        "title": "every status answer current, and one link of the chain is absent",
        "setup": {
            "links": ["root"],
            "status": {"root": "active"},
        },
        "expected": {
            "verdict": "DENY",
            "reason": "ANCESTOR_MISSING@0",
            "authority_status": "invalid",
            "authority": "unbound",
            "cascade_complete": False,
            "links": 2,
            "stale_link": None,
        },
        "repair": {"links": ["root", "middle"], "status": {"middle": "active", "root": "active"}},
    },
]


def envelope() -> dict[str, Any]:
    """A well-formed request whose plant facts all hold, so only the chain decides."""
    return {
        "endpoint": "/evaluate",
        "request": {
            "schema": "agentic_datacenter.gate.http/1",
            "session": "fc-session",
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
                "correlation_id": CORRELATION_ID,
                "action_ref": "action:0123456789abcdef",
                "time_anchor": "2026-01-01T00:00:00Z",
                "issued_at": "2026-01-01T00:10:00.000Z",
            },
        },
    }


class Workspace:
    """The files one case needs: keys, tokens, and a policy for the adapter.

    The chain is root -> middle -> leaf. Each link commits to the parent's
    content hash inside the child's signature, so a link cannot be swapped for
    another with the same id. `links` names the statements the site holds: the
    leaf is always presented, and anything absent from `links` is a statement
    the site never received.
    """

    def __init__(self, root: Path):
        self.root = root
        self.issuer = nti.Ed25519KeyPair()
        self.receipt_key = nti.PqcKeyPair()
        (root / "signing-key.json").write_text(self.receipt_key.to_json())
        (root / "receipt-key.hex").write_text(self.receipt_key.public_key_hex())

    def _sign(self, token_id: str, parent_json: str | None = None) -> str:
        builder = nti.TokenBuilder(token_id, ISSUER, CAPABILITY)
        if parent_json is not None:
            builder.parent_from_json(parent_json)
        builder.requires_status_check(True)
        return builder.sign(self.issuer.private_key_bytes())

    def chain(self) -> dict[str, str]:
        """The whole chain, leaf last, whether or not the site is given all of it."""
        root = self._sign("root")
        middle = self._sign("middle", root)
        leaf = self._sign("leaf", middle)
        return {"root": root, "middle": middle, "leaf": leaf}

    def run_case(
        self,
        case: dict[str, Any],
        *,
        links: list[str] | None = None,
        status: dict[str, str] | None = None,
        control: bool = False,
    ) -> dict[str, Any]:
        setup = case["setup"]
        tokens = self.chain()
        held = links if links is not None else setup["links"]
        statuses = status if status is not None else setup["status"]

        (self.root / "token.json").write_text(tokens["leaf"])
        (self.root / "parents.json").write_text(
            json.dumps([json.loads(tokens[name]) for name in held])
        )

        config: dict[str, Any] = {
            "grants": [
                {"actor": ISSUER, "capability": CAPABILITY},
                {"actor": "sub_agent", "capability": CAPABILITY},
            ],
            "issuer_keys": [{"id": ISSUER, "public_key_hex": self.issuer.public_key_bytes().hex()}],
            "chain_policy": "required",
            "token_status": statuses,
        }
        policy_file = self.root / "policy.json"
        policy_file.write_text(json.dumps(config))

        env = {
            **os.environ,
            "ADC_NTI_POLICY": str(policy_file),
            "ADC_NTI_TOKEN_FILE": str(self.root / "token.json"),
            "ADC_NTI_PARENT_FILE": str(self.root / "parents.json"),
            "ADC_NTI_SIGNING_KEY_FILE": str(self.root / "signing-key.json"),
            "ADC_NTI_RECEIPTS_FILE": str(self.root / "receipts.jsonl"),
            "ADC_RECEIPTS_FILE": str(self.root / "adc-receipts.jsonl"),
        }
        env.pop("ADC_NTI_ASSUME_PARENT_ACTIVE", None)
        env.pop("ADC_NTI_CONTROL_SKIP_ANCESTOR_STATUS", None)
        if control:
            env["ADC_NTI_CONTROL_SKIP_ANCESTOR_STATUS"] = "1"

        process = subprocess.run(
            [sys.executable, str(ADAPTER)],
            input=json.dumps(envelope()),
            capture_output=True,
            text=True,
            env=env,
            cwd=str(INTEGRATION),
            check=False,
        )
        if process.returncode != 0:
            raise RuntimeError(f"adapter failed: {process.stderr.strip()[:400]}")
        return json.loads(process.stdout)


def receipt_check(answer: dict[str, Any], key_hex: str) -> tuple[bool, str]:
    """Verify the receipt the adapter returned, using the public key alone."""
    receipt = answer.get("receipt")
    if not receipt:
        return False, "no receipt in the answer"
    failures = nti_receipt.verify(receipt, nti.PqcVerifier.from_public_key_hex(key_hex))
    # /3 carries correlation_id; /4 carries receipt_id, which the adapter sets
    # from the correlation. Checking only the /3 member failed every /4 receipt.
    if (receipt.get("correlation_id") or receipt.get("receipt_id")) != CORRELATION_ID:
        failures.append("receipt does not carry the correlation inside its body")
    return (not failures), "; ".join(failures)


def observed(answer: dict[str, Any]) -> dict[str, Any]:
    receipt = answer.get("receipt") or {}
    diagnostics = receipt.get("diagnostics") or {}
    return {
        "verdict": answer.get("verdict"),
        "reason": (answer.get("reasons") or [""])[0],
        "authority_status": diagnostics.get("authority_status"),
        "authority": (answer.get("reason_details") or {}).get("authority"),
        "authority_holds": answer.get("authority_holds"),
        "cascade_complete": diagnostics.get("cascade_complete"),
        "links": [
            {
                "token_id": link.get("token_id"),
                "position": link.get("position"),
                "role": link.get("role"),
                "status": link.get("status"),
                "status_check_attempted": link.get("status_check_attempted"),
            }
            for link in (diagnostics.get("links") or [])
        ],
    }


def matches(got: dict[str, Any], expected: dict[str, Any], verified: bool) -> bool:
    if not verified:
        return False
    if got["verdict"] != expected["verdict"] or got["reason"] != expected["reason"]:
        return False
    if got["authority_status"] != expected["authority_status"]:
        return False
    if got["authority"] != expected["authority"]:
        return False
    if got["cascade_complete"] is not expected["cascade_complete"]:
        return False
    if len(got["links"]) != expected["links"]:
        return False
    stale = expected["stale_link"]
    if stale is not None:
        link = next((link for link in got["links"] if link["token_id"] == stale["token_id"]), None)
        if link is None or link["status"] != "stale":
            return False
        if link["status_check_attempted"] is not stale["status_check_attempted"]:
            return False
    return True


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--out",
        default=str(HERE / "runs" / f"nti-{VERSION}-fc.json"),
        help="where to write the run file",
    )
    args = parser.parse_args()

    # The run file is named for the engine that answered it, so the engine is
    # checked rather than assumed: a case that passes on another version is a
    # different claim.
    engine_version = installed_version("ube-foundation")
    if engine_version != VERSION:
        print(
            f"this corpus is written for ube-foundation {VERSION}, installed is {engine_version}",
            file=sys.stderr,
        )
        return 2

    rows: list[dict[str, Any]] = []
    failed = 0

    with tempfile.TemporaryDirectory() as tmp:
        workspace = Workspace(Path(tmp))
        key_hex = (Path(tmp) / "receipt-key.hex").read_text().strip()

        for case in CASES:
            answer = workspace.run_case(case)
            got = observed(answer)
            verified, why = receipt_check(answer, key_hex)
            expected = case["expected"]
            matched = matches(got, expected, verified)
            failed += 0 if matched else 1
            print(
                f"{'PASS' if matched else 'FAIL'} {case['id']}: {got['verdict']} {got['reason']} "
                f"({got['authority_status']}, {got['authority']}) "
                f"receipt={'ok' if verified else why}"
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

            # The repair: the same chain with only the failing property put right.
            repair = case["repair"]
            answer = workspace.run_case(case, **repair)
            repaired = observed(answer)
            repair_verified, repair_why = receipt_check(answer, key_hex)
            flipped = (
                repaired["verdict"] == "ALLOW"
                and repaired["authority_status"] == "valid"
                and repair_verified
            )
            failed += 0 if flipped else 1
            print(
                f"repair {case['id']}: {'flips to ALLOW' if flipped else 'DOES NOT FLIP'} "
                f"({repaired['verdict']} {repaired['reason']} {repaired['authority_status']}, "
                f"receipt={'ok' if repair_verified else repair_why})"
            )
            rows[-1]["repair"] = {
                "how": repair,
                "observed": repaired,
                "receipt_verified": repair_verified,
                "flips_to_allow": flipped,
            }

        # The harness control: with the ancestor status check declined, both cases
        # must stop passing. If they still pass, they were never testing the check.
        control: list[dict[str, Any]] = []
        control_ok = True
        for case in CASES:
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
        "version": engine_version,
        "adapter": "integrations/agentic-datacenter/adapter.py",
        "cases": "freshness and completeness, written from the AAE draft",
        "aae": AAE_DRAFT,
        "ancestor_check": "enabled",
        "decision_rule": (
            "NTI: a chain is honoured only when every link is present and every link's status "
            "is established and current; a complete set with a stale answer and a fresh set "
            "with a missing link are both refusals, and each names the link and whether the "
            "check was made"
        ),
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
    out.write_text(json.dumps(run, indent=2, sort_keys=True, ensure_ascii=False) + "\n")
    print(
        f"\n{len(rows)} cases, {failed} failure(s); "
        f"control {'detected' if control_ok else 'MISSED'}"
    )
    print(f"run file: {out}")
    return 0 if failed == 0 and control_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
