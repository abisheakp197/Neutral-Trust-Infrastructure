"""NTI as the authorization gate for Agentic-Datacenter.

Derived from `examples/command-gate/adapter.py` (MIT) in
agentic-datacenter/agentic-datacenter. The envelope handling, the answer
envelope, the outcome path and the receipt file are theirs; `decide()` is
replaced. Their starter decides from the premises it was handed. This one asks
NTI's TrustEngine and reports what it said.

The engine is the authority: it holds the grants, the pinned issuer keys and
the capability token's caveats. The premises this adapter still checks itself
are the ones NTI cannot see, because they are facts about the plant rather than
about authority: a write that does not parse, a bound the contract exceeds, a
premise that is false or unknown. Those are checked first so an unexecutable
or unestablished step is never put to the engine at all.

Configuration, all optional:

- ``ADC_NTI_POLICY``: JSON policy file, see ``policy_example()``.
- ``ADC_NTI_TOKEN_FILE``: JSON capability token to place in every request.
  Its caveats are what the engine enforces: expiry, risk ceiling, value limit.
- ``ADC_NTI_SIGNING_KEY_FILE``: ML-DSA-87 keypair JSON for receipts. Without
  it, decisions are still made but no PQ receipt is written.
- ``ADC_NTI_RECEIPTS_FILE``: where PQ-signed receipts are appended.
- ``ADC_NTI_MEASUREMENT``: the workload digest the caller read from the
  runtime. Actors bound to a workload are denied when it is missing.
- ``ADC_NTI_RISK_TIERS``: JSON object mapping ``premises.risk_tier`` to basis
  points, default ``{"low": 2500, "medium": 5000, "high": 8000}``.

Their receipts file (``ADC_RECEIPTS_FILE``) is written in their format as
before, so ``agentic-datacenter gate verify-receipts`` keeps working. The PQ
receipts are a second, stronger record: they commit to the engine's input and
answer and are signed with ML-DSA-87.
"""

from __future__ import annotations

import json
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import nti_receipt
import ube_foundation as nti

SCHEMA = "agentic_datacenter.gate.http/1"
APPROVERS = {"one_operator": 1, "two_person": 2}
DEFAULT_RISK_TIERS = {"low": 2500, "medium": 5000, "high": 8000}
DEFAULT_RISK_BPS = 5000
DEFAULT_TIME_ANCHOR = "2026-01-01T00:00:00Z"


def policy_example() -> dict[str, Any]:
    """The shape ``ADC_NTI_POLICY`` expects."""
    return {
        "grants": [{"actor": "site-agent", "capability": "chw.set_supply_setpoint.v1"}],
        "issuer_keys": [{"id": "site-issuer", "public_key_hex": "..."}],
        "identity_keys": [{"actor": "site-agent", "public_key_hex": "..."}],
        "workload_measurements": [{"actor": "site-agent", "measurement": "sha256:..."}],
        "revoked_tokens": ["tok-1"],
        "risk_tiers": DEFAULT_RISK_TIERS,
    }


def engine() -> nti.TrustEngine:
    """Build the engine from ``ADC_NTI_POLICY``. No policy means no grants: deny all."""
    built = nti.TrustEngine()
    path = os.environ.get("ADC_NTI_POLICY")
    if not path:
        return built
    policy = json.loads(Path(path).read_text(encoding="utf-8"))
    for grant in policy.get("grants", []):
        built.grant(grant["actor"], grant["capability"])
    for key in policy.get("issuer_keys", []):
        built.register_issuer_key(key["id"], bytes.fromhex(key["public_key_hex"]))
    for key in policy.get("identity_keys", []):
        built.register_pqc_identity_key(
            key["actor"],
            bytes.fromhex(key["public_key_hex"]),
            key.get("workload_measurement"),
        )
    for entry in policy.get("workload_measurements", []):
        built.register_workload_measurement(entry["actor"], entry["measurement"])
    for token_id in policy.get("revoked_tokens", []):
        built.revoke_token(token_id)
    return built


ENGINE = engine()


def risk_tiers() -> dict[str, int]:
    raw = os.environ.get("ADC_NTI_RISK_TIERS")
    return json.loads(raw) if raw else DEFAULT_RISK_TIERS


def simulated_now(request: dict[str, Any]) -> str | None:
    """The request's simulated instant as RFC 3339 UTC, or None if it has none.

    Never the wall clock: a run has to replay to the same verdict, and an
    expiry caveat must be judged against the simulation, not against today.
    Agentic-Datacenter already derives `correlation.issued_at` from
    `premises.time_ms` and `correlation.time_anchor`, so prefer it; fall back to
    doing that arithmetic here.
    """
    correlation = request.get("correlation") or {}
    if issued := correlation.get("issued_at"):
        return issued
    time_ms = (request.get("premises") or {}).get("time_ms")
    if time_ms is None:
        return None
    anchor = datetime.fromisoformat(
        (correlation.get("time_anchor") or DEFAULT_TIME_ANCHOR).replace("Z", "+00:00")
    ).astimezone(timezone.utc)
    moment = anchor + timedelta(milliseconds=int(time_ms))
    return moment.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def capability_token() -> dict[str, Any] | None:
    path = os.environ.get("ADC_NTI_TOKEN_FILE")
    return json.loads(Path(path).read_text(encoding="utf-8")) if path else None


def signing_key() -> Any:
    path = os.environ.get("ADC_NTI_SIGNING_KEY_FILE")
    if not path:
        return None
    return nti.PqcKeyPair.from_json(Path(path).read_text(encoding="utf-8"))


def nti_request(request: dict[str, Any], now: str) -> dict[str, Any]:
    """Translate one gate request into the engine's ActionRequest."""
    premises = request["premises"]
    proposal = request.get("proposal") or {}
    arguments = proposal.get("arguments") or {}
    tier = premises.get("risk_tier")
    bps = risk_tiers().get(str(tier), DEFAULT_RISK_BPS)

    payload: dict[str, Any] = {
        "risk_score": bps / 10_000,
        "contract_id": proposal.get("contract_id"),
        "arguments": arguments,
        "writes": premises.get("writes", []),
        "risk_tier": tier,
        "approval": premises.get("approval"),
        "rollback_available": premises.get("rollback_available"),
        "restore": premises.get("restore"),
        "time_ms": premises.get("time_ms"),
        "session": request.get("session"),
        "action_ref": (request.get("correlation") or {}).get("action_ref"),
        "evaluated_at": now,
    }
    if isinstance(arguments.get("amount"), int):
        payload["amount"] = arguments["amount"]
    if isinstance(arguments.get("path"), str):
        payload["path"] = arguments["path"]

    built: dict[str, Any] = {
        "id": (request.get("correlation") or {}).get("correlation_id")
        or proposal.get("proposal_id")
        or "adc",
        "actor": (request.get("actor") or {}).get("principal", ""),
        "capability": proposal.get("contract_id", ""),
        "action": "execute",
        "input": payload,
    }
    if token := capability_token():
        built["token"] = token
    return built


def answer(verdict: str, reasons: list[str], code: str) -> dict[str, Any]:
    """Return the common answer envelope."""
    return {"schema": SCHEMA, "verdict": verdict, "reasons": reasons, "reason_codes": [code]}


def decide(request: dict[str, Any]) -> dict[str, Any]:
    """Ask NTI, then report its verdict in the gate's vocabulary."""
    return _decide(request)[0]


def _decide(
    request: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, Any] | None, dict[str, Any] | None]:
    """The answer, plus what NTI was asked and answered, or Nones if it was not asked."""
    premises = request["premises"]

    for field, code in (
        ("schema_errors", "malformed"),
        ("bound_errors", "limit"),
        ("limit_errors", "limit"),
    ):
        if errors := premises.get(field) or []:
            return answer("DENY", list(errors), code), None, None
    if not premises.get("contract_known") or not premises.get("writes"):
        return answer("DENY", ["no valid bounded write"], "malformed"), None, None

    checks = premises.get("premises") or []
    if any(check.get("holds") is False for check in checks):
        return answer("DENY", ["a required premise failed"], "premise"), None, None
    if any(check.get("holds") is not True for check in checks):
        return answer("ABSTAIN", ["a required premise is unavailable"], "evidence"), None, None

    now = simulated_now(request)
    if now is None:
        return answer("ABSTAIN", ["simulated time is unavailable"], "evidence"), None, None

    built = nti_request(request, now)
    if not built["actor"] or not built["capability"]:
        return answer("DENY", ["no authenticated actor or contract to authorize"], "authority"), None, None

    result = json.loads(
        ENGINE.evaluate_at(json.dumps(built), now, os.environ.get("ADC_NTI_MEASUREMENT"))
    )
    decision = result["decision"]

    if decision == "Deny":
        return answer("DENY", [result.get("reason") or "NTI denied"], "policy"), built, result

    approval = premises.get("approval")
    if approval in APPROVERS:
        verdict = {
            **answer("VERIFY", ["this contract requires human approval"], "approval"),
            "required_approvers": APPROVERS[approval],
        }
        return verdict, built, result
    if approval != "none":
        return answer("ABSTAIN", ["approval requirement is unavailable"], "approval"), built, result
    return answer("ALLOW", ["NTI authorized the proposed writes"], "policy"), built, result


def receipt(line: dict[str, Any]) -> None:
    """Append one receipt line to ``ADC_RECEIPTS_FILE``, in their format."""
    path = os.environ.get("ADC_RECEIPTS_FILE")
    if path:
        with open(path, "a", encoding="utf-8") as out:
            out.write(json.dumps(line, sort_keys=True) + "\n")


def pq_receipt(
    request: dict[str, Any], built: dict[str, Any], result: dict[str, Any], decision: dict[str, Any]
) -> None:
    """Append an ML-DSA-87 signed, Merkle-rooted receipt for this decision."""
    path = os.environ.get("ADC_NTI_RECEIPTS_FILE")
    key = signing_key()
    if not path or key is None:
        return
    signed = nti_receipt.build(
        request=request,
        nti_request=built,
        nti_response=result,
        decision=decision,
        signing_key=key,
    )
    with open(path, "a", encoding="utf-8") as out:
        out.write(json.dumps(signed, sort_keys=True) + "\n")


def main() -> int:
    """Read one request and return one JSON decision on standard output."""
    if sys.argv[1:] == ["--public-key"]:
        key = signing_key()
        if key is None:
            print("set ADC_NTI_SIGNING_KEY_FILE first", file=sys.stderr)
            return 1
        print(key.public_key_hex())
        return 0
    try:
        envelope = json.load(sys.stdin)
        request = envelope["request"]
        if request["schema"] != SCHEMA:
            raise ValueError("unsupported request schema")
        endpoint = envelope["endpoint"]
        if endpoint == "/outcome":
            if request.get("correlation_id"):
                receipt({"correlation_id": request["correlation_id"], "outcome": request["status"]})
            return 0
        if endpoint != "/evaluate":
            raise ValueError("unsupported endpoint")

        decision, built, result = _decide(request)
        tie = request.get("correlation") or {}
        if tie:
            decision["decision_id"] = "nti-" + tie["action_ref"][7:19]
            receipt(
                {
                    "correlation_id": tie["correlation_id"],
                    "action_ref": tie["action_ref"],
                    "verdict": decision["verdict"],
                    "decision_id": decision["decision_id"],
                }
            )
        # Only a decision the engine actually reached is receipted: the early
        # checks above never asked it, and a receipt would then claim an
        # authorization that did not happen.
        if built is not None and result is not None:
            pq_receipt(request, built, result, decision)
        print(json.dumps(decision, sort_keys=True))
    except (AttributeError, KeyError, TypeError, ValueError) as error:
        print(f"adapter request error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
