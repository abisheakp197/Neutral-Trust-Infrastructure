"""What happens to a risk score that arrives from outside the engine.

Three questions, asked of the integration rather than the engine alone:

1. the score comes from an untrusted source;
2. the score is stale;
3. the score was issued for a different request.

Each is refused before anything is authorized, and the refusal names its cause.
Cases RK-1 to RK-3 go through the gate adapter over the same command-per-decision
wire format Agentic-Datacenter uses. RK-4 to RK-6 exercise assertions the adapter
never produces, because the adapter is honest: a forged, replayed or stale
assertion has to be built by the caller who would attack it, so those cases call
the engine directly with the request the adapter would have sent.

    python risk/run_risk_cases.py
    python risk/run_risk_cases.py --out risk/runs/nti-0.4.2-risk.json

Exit status is 0 only when every case matches its expectation, including that a
refusal is recorded with a reason and that an allowance carries a verifiable
receipt with the correlation_id inside the signature.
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
RISK_ISSUER = "risk-desk"
CAPABILITY = "chw.set_supply_setpoint.v1"
THRESHOLD_BPS = 6500
MAX_AGE_SECS = 300
TIME_MS = 600_000  # 2026-01-01T00:10:00Z, the adapter's simulated clock
NOW = "2026-01-01T00:10:00Z"
FRESH = "2026-01-01T00:09:30Z"
STALE = "2026-01-01T00:00:00Z"
VERSION = "0.5.0"


def envelope(time_ms: int = TIME_MS, tier: str = "R1", setpoint: float = 18.5) -> dict[str, Any]:
    """One well-formed step whose plant facts all hold, so only the score decides."""
    return {
        "endpoint": "/evaluate",
        "request": {
            "schema": "agentic_datacenter.gate.http/1",
            "session": "risk-session",
            "correlation": {
                "correlation_id": "corr-risk",
                "action_ref": "action:risk-1",
            },
            "proposal": {
                "proposal_id": "prop-risk-1",
                "contract_id": CAPABILITY,
                "arguments": {"setpoint_c": setpoint},
            },
            "actor": {"principal": "sub_agent"},
            "premises": {
                "time_ms": time_ms,
                "contract_known": True,
                "risk_tier": tier,
                "approval": "none",
                "writes": [
                    {"path": "cooling.chw_plant[CHW].chws_sp_c", "before": 18.0, "after": setpoint}
                ],
                "premises": [
                    {"expr": "all(pod.supply_air_c <= 25.0)", "holds": True, "detail": "holds"}
                ],
                "rollback_available": True,
            },
        },
    }


def request_body(token_json: str, assertion: dict[str, Any] | None = None) -> dict[str, Any]:
    """The request the adapter sends the engine, for the cases the adapter cannot build."""
    body: dict[str, Any] = {
        "id": "corr-risk",
        "actor": "sub_agent",
        "capability": CAPABILITY,
        "action": "execute",
        "input": {"risk_score": 0.3, "contract_id": CAPABILITY, "evaluated_at": NOW},
        "token": json.loads(token_json),
    }
    if assertion is not None:
        body["risk_assertion"] = assertion
    return body


class Fixture:
    def __init__(self, root: Path) -> None:
        self.root = root
        self.token_key = nti.Ed25519KeyPair()
        self.risk_key = nti.Ed25519KeyPair()
        self.stranger_key = nti.Ed25519KeyPair()
        self.receipt_key = nti.PqcKeyPair()
        (root / "signing-key.json").write_text(self.receipt_key.to_json())
        (root / "receipt-key.hex").write_text(self.receipt_key.public_key_hex())
        (root / "risk-seed.hex").write_text(self.risk_key.private_key_bytes().hex())
        builder = nti.TokenBuilder("tok-risk", ISSUER, CAPABILITY)
        builder.risk_attested_below(THRESHOLD_BPS, MAX_AGE_SECS)
        self.token_json = builder.sign(self.token_key.private_key_bytes())
        (root / "token.json").write_text(self.token_json)

    def policy(
        self,
        *,
        register_risk_key: bool = True,
        attestation_issuer: str = RISK_ISSUER,
        attestation_key: bool = True,
    ) -> dict[str, Any]:
        config: dict[str, Any] = {
            "grants": [
                {"actor": ISSUER, "capability": CAPABILITY},
                {"actor": "sub_agent", "capability": CAPABILITY},
            ],
            "issuer_keys": [{"id": ISSUER, "public_key_hex": self.token_key.public_key_bytes().hex()}],
            "revoked_tokens": [],
            "chain_policy": "required",
            "risk_tiers": {"R1": 3000},
        }
        if register_risk_key:
            settings: dict[str, Any] = {"issuer": attestation_issuer}
            if attestation_key:
                settings["public_key_hex"] = self.risk_key.public_key_bytes().hex()
            settings["key_file"] = str(self.root / "risk-seed.hex")
            config["risk_attestation"] = settings
        return config

    def run_adapter(
        self,
        config: dict[str, Any],
        with_risk_key: bool = True,
        request: dict[str, Any] | None = None,
        extra_env: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        policy_file = self.root / "policy.json"
        policy_file.write_text(json.dumps(config))
        env = dict(os.environ)
        env.update(
            {
                "ADC_NTI_POLICY": str(policy_file),
                "ADC_NTI_TOKEN_FILE": str(self.root / "token.json"),
                "ADC_NTI_SIGNING_KEY_FILE": str(self.root / "signing-key.json"),
                "ADC_NTI_RECEIPTS_FILE": str(self.root / "receipts.jsonl"),
                "ADC_RECEIPTS_FILE": str(self.root / "adc-receipts.jsonl"),
            }
        )
        if with_risk_key:
            env["ADC_NTI_RISK_KEY_FILE"] = str(self.root / "risk-seed.hex")
        else:
            env.pop("ADC_NTI_RISK_KEY_FILE", None)
        if extra_env:
            env.update(extra_env)
        process = subprocess.run(
            [sys.executable, str(ADAPTER)],
            input=json.dumps(request if request is not None else envelope()),
            capture_output=True,
            text=True,
            env=env,
        )
        if process.returncode != 0:
            raise RuntimeError(f"adapter failed: {process.stderr.strip()}")
        return json.loads(process.stdout)

    def assertion(
        self,
        body: dict[str, Any],
        *,
        score_bps: int = 3000,
        issued_at: str = FRESH,
        issuer: str = RISK_ISSUER,
        key: Any | None = None,
        bind_to: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        seed = (key or self.risk_key).private_key_bytes()
        signed = json.loads(
            nti.sign_risk_assertion(
                score_bps,
                issued_at,
                json.dumps(bind_to if bind_to is not None else body),
                issuer,
                seed,
            )
        )
        return signed

    def decide(self, config: dict[str, Any], body: dict[str, Any]) -> dict[str, Any]:
        engine = nti.TrustEngine()
        for grant in config["grants"]:
            engine.grant(grant["actor"], grant["capability"])
        for key in config["issuer_keys"]:
            engine.register_issuer_key(key["id"], bytes.fromhex(key["public_key_hex"]))
        settings = config.get("risk_attestation") or {}
        if settings.get("public_key_hex"):
            engine.register_risk_issuer(
                settings["issuer"], bytes.fromhex(settings["public_key_hex"])
            )
        engine.set_chain_policy(config.get("chain_policy", "required"))
        return json.loads(engine.evaluate_at(json.dumps(body), NOW, None))


def receipt_tie(receipt: dict[str, Any]) -> str | None:
    """What the adapter puts in a receipt to tie it to the request it answers:
    correlation_id in /3 and /2, receipt_id in /4, which the adapter sets from
    the correlation."""
    return receipt.get("correlation_id") or receipt.get("receipt_id")


def receipt_check(answer: dict[str, Any], key_hex: str) -> tuple[bool, str]:
    receipt = answer.get("receipt")
    if not receipt:
        return False, "no receipt in the answer"
    failures = nti_receipt.verify(receipt, nti.PqcVerifier.from_public_key_hex(key_hex))
    if receipt_tie(receipt) != "corr-risk":
        failures.append("receipt does not carry the correlation inside its body")
    return (not failures), "; ".join(failures)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", default=str(HERE / "runs" / f"nti-{VERSION}-risk.json"))
    args = parser.parse_args()

    rows: list[dict[str, Any]] = []
    failures = 0
    with tempfile.TemporaryDirectory() as tmp:
        fixture = Fixture(Path(tmp))
        key_hex = (Path(tmp) / "receipt-key.hex").read_text().strip()

        # RK-1: attested, fresh, below the threshold.
        answer = fixture.run_adapter(fixture.policy())
        verified, why = receipt_check(answer, key_hex)
        rows.append(
            {
                "id": "RK-1",
                "layer": "adapter",
                "title": "score attested by a registered issuer, fresh, below the threshold",
                "expected": {"verdict": "ALLOW", "receipt_verified": True},
                "observed": {
                    "verdict": answer.get("verdict"),
                    "authority_holds": answer.get("authority_holds"),
                    "reason_codes": answer.get("reason_codes"),
                    "receipt_verified": verified,
                    "receipt_detail": why,
                },
            }
        )
        failures += 0 if (answer.get("verdict") == "ALLOW" and verified) else 1

        # RK-2: no attestation at all. The number is present; nobody stands behind it.
        answer = fixture.run_adapter(fixture.policy(register_risk_key=False), with_risk_key=False)
        rows.append(
            {
                "id": "RK-2",
                "layer": "adapter",
                "title": "no risk issuer configured, so the score is unattested",
                "expected": {"verdict": "DENY", "reason_codes": ["evidence"]},
                "observed": {
                    "verdict": answer.get("verdict"),
                    "reasons": answer.get("reasons"),
                    "reason_codes": answer.get("reason_codes"),
                },
            }
        )
        failures += 0 if (answer.get("verdict") == "DENY" and answer.get("reason_codes") == ["evidence"]) else 1

        # RK-3: an issuer nobody registered.
        answer = fixture.run_adapter(
            fixture.policy(attestation_issuer="stranger", attestation_key=False)
        )
        rows.append(
            {
                "id": "RK-3",
                "layer": "adapter",
                "title": "score signed by an issuer the policy does not trust",
                "expected": {"verdict": "DENY", "reason_contains": "not trusted"},
                "observed": {
                    "verdict": answer.get("verdict"),
                    "reasons": answer.get("reasons"),
                    "reason_codes": answer.get("reason_codes"),
                },
            }
        )
        failures += 0 if (
            answer.get("verdict") == "DENY"
            and any("not trusted" in r for r in answer.get("reasons", []))
        ) else 1

        config = fixture.policy()
        body = request_body(fixture.token_json)

        # RK-4: the score is raised after the issuer signed it.
        forged = fixture.assertion(body, score_bps=3000)
        forged["score_bps"] = 100
        result = fixture.decide(config, {**body, "risk_assertion": forged})
        rows.append(
            {
                "id": "RK-4",
                "layer": "engine",
                "title": "score raised after signing",
                "expected": {"decision": "Deny", "reason_contains": "signature"},
                "observed": {"decision": result.get("decision"), "reason": result.get("reason")},
            }
        )
        failures += 0 if (
            result.get("decision") == "Deny" and "signature" in str(result.get("reason"))
        ) else 1

        # RK-5: a genuine assertion for a quieter request, moved onto this one.
        quieter = request_body(fixture.token_json)
        quieter["input"]["setpoint_c"] = 18.0
        replayed = fixture.assertion(quieter, score_bps=100)
        result = fixture.decide(config, {**body, "risk_assertion": replayed})
        rows.append(
            {
                "id": "RK-5",
                "layer": "engine",
                "title": "assertion issued for a different request",
                "expected": {"decision": "Deny", "reason_contains": "different request"},
                "observed": {"decision": result.get("decision"), "reason": result.get("reason")},
            }
        )
        failures += 0 if (
            result.get("decision") == "Deny" and "different request" in str(result.get("reason"))
        ) else 1

        # RK-6: an honest assertion that is too old to stand for this instant.
        stale = fixture.assertion(body, score_bps=3000, issued_at=STALE)
        result = fixture.decide(config, {**body, "risk_assertion": stale})
        rows.append(
            {
                "id": "RK-6",
                "layer": "engine",
                "title": "assertion older than max_age_secs",
                "expected": {"decision": "Deny", "reason_contains": "stale"},
                "observed": {"decision": result.get("decision"), "reason": result.get("reason")},
            }
        )
        failures += 0 if (
            result.get("decision") == "Deny" and "stale" in str(result.get("reason"))
        ) else 1

    record = {
        "schema": "nti.risk-cases/1",
        "version": VERSION,
        "engine": "ube-foundation",
        "caveat": "risk_attested_below",
        "threshold_bps": THRESHOLD_BPS,
        "max_age_secs": MAX_AGE_SECS,
        "evaluated_at": NOW,
        "rows": rows,
        "failures": failures,
    }
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(record, indent=2) + "\n")

    for row in rows:
        observed = row["observed"]
        verdict = observed.get("verdict") or observed.get("decision")
        detail = observed.get("reason") or ", ".join(observed.get("reasons") or [])
        print(f"{row['id']:5} {row['layer']:8} {verdict:6} {detail}")
    print(f"\n{len(rows) - failures} of {len(rows)} cases match; run file: {out}")
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
