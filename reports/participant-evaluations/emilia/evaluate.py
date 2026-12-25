"""Apply an explicit company authorization rule to EMILIA's verified evidence.

Two layers, kept apart on purpose:

  conformance  nti-conformance answers "are these bytes intact and attributable",
               and it answers per artefact. It has no input for a company rule.
  policy       this file answers "was the authority the receipt names in force at
               the instant this company's rule names". The instant comes from
               policy/*.json and from nowhere else: nothing here reads a timestamp
               to decide which rule applies.

    python evaluate.py --policy policy/authority-at-signing.json
    python evaluate.py --policy policy/authority-at-acceptance.json [--bundle DIR] [--json]
    python evaluate.py --policy policy/authority-at-supplier-acceptance.json \
        --bundle bundles-control --acceptance acceptance-1000.json

Exit 0 PASS, 1 FAIL, 2 INCONCLUSIVE, 64 usage. A refusal to guess is 64, not 2.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "integrations" / "agentic-datacenter"))

import nti_receipt  # noqa: E402
from dilithium_py.ml_dsa import ML_DSA_87  # noqa: E402

PASS, FAIL, INCONCLUSIVE = "PASS", "FAIL", "INCONCLUSIVE"
SEVERITY = {PASS: 0, INCONCLUSIVE: 1, FAIL: 2}
EXIT = {PASS: 0, FAIL: 1, INCONCLUSIVE: 2}

INSTANTS = {
    "gates.signing.issued_at": ("receipt-signing.json", "issued_at"),
    "gates.acceptance.issued_at": ("receipt-acceptance.json", "issued_at"),
}
ACCEPTANCE_RULE = "supplier.acceptance.accepted_at"
RECEIPT_NAMES = ("receipt-signing.json", "receipt-acceptance.json")


def canonical(value) -> bytes:
    return nti_receipt.canonical_bytes(value)


def load(path: pathlib.Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def verify_signature(statement: dict, public_key_hex: str) -> bool:
    signature = statement.get("signature") or {}
    body = canonical({key: value for key, value in statement.items() if key != "signature"})
    if signature.get("alg") != "ML-DSA-87":
        return False
    try:
        return ML_DSA_87.verify(bytes.fromhex(public_key_hex), body, bytes.fromhex(signature.get("value", "")))
    except Exception:
        return False


def run_conformance(receipt: pathlib.Path, public_key: pathlib.Path) -> dict:
    """Ask the verifier the question it can answer, and keep its exact answer."""
    completed = subprocess.run(
        [sys.executable, "-m", "nti_conformance.cli", "--receipt", str(receipt),
         "--public-key", str(public_key), "--json"],
        capture_output=True, text=True, cwd=ROOT,
    )
    try:
        payload = json.loads(completed.stdout or "{}")
    except json.JSONDecodeError:
        payload = {}
    return {
        "verdict": payload.get("final_verdict"),
        "integrity": payload.get("integrity_verdict"),
        "authority": payload.get("authority_verdict"),
        "exit": completed.returncode,
        "stderr": completed.stderr.strip(),
        "failures": payload.get("failures", []),
        "undecidable": payload.get("undecidable", []),
    }


def evaluate(bundle: pathlib.Path, policy: dict, acceptance_name: str | None = None) -> dict:
    bundle = bundle.resolve()
    findings: list[str] = []
    layers: dict[str, str] = {}
    acceptance = None

    rule_name = policy.get("evaluate_authority_at", "")
    if rule_name != ACCEPTANCE_RULE and rule_name not in INSTANTS:
        raise SystemExit(f"policy names an instant this harness cannot locate: {rule_name!r}")

    gate_key = (bundle / "keys" / "gate.pub").read_text().strip()
    company_key = (bundle / "keys" / "company.pub").read_text().strip()

    order = load(bundle / "order.json")
    order_digest = hashlib.sha256(canonical(order)).hexdigest()

    receipts = {
        name: load(bundle / name)
        for name in RECEIPT_NAMES
        if (bundle / name).exists()
    }
    conformance = {}
    for name in receipts:
        conformance[name] = run_conformance(bundle / name, bundle / "keys" / "gate.pub")

    if rule_name == ACCEPTANCE_RULE:
        # The acceptance instant comes from a supplier-signed record, not from
        # the signing receipt and not from a verifier guess. The signing receipt
        # and the withdrawal record stay fixed; only this record changes.
        acceptance_name = acceptance_name or "acceptance.json"
        acceptance_path = bundle / acceptance_name
        if not acceptance_path.exists():
            findings.append(f"supplier acceptance record {acceptance_name} is missing")
            return _result(
                bundle, policy, layers, INCONCLUSIVE, findings, conformance, order_digest, None,
                {"record": acceptance_name, "signature": "not_established", "order": "not_established"},
            )
        acceptance = load(acceptance_path)
        supplier_key_path = bundle / "keys" / "supplier.pub"
        supplier_ok = False
        if not supplier_key_path.exists():
            findings.append("supplier.pub is missing, so the acceptance record cannot be attributed")
        else:
            supplier_ok = verify_signature(acceptance, supplier_key_path.read_text().strip())
        order_ok = (
            acceptance.get("order_id") == order.get("order_id")
            and acceptance.get("order_digest") == order_digest
        )
        instant = acceptance.get("accepted_at")
        received_at = acceptance.get("received_at")
        timing_ok = (
            received_at is None
            or (isinstance(received_at, str) and isinstance(instant, str) and received_at <= instant)
        )
        layers["acceptance_signature"] = PASS if supplier_ok else FAIL
        layers["acceptance_order"] = PASS if order_ok else FAIL
        layers["acceptance_timing"] = PASS if timing_ok else FAIL
        if not supplier_ok:
            findings.append("supplier acceptance record does not carry a valid signature by the supplier key")
        if not order_ok:
            findings.append("supplier acceptance record does not name this order's id and digest")
        if not timing_ok:
            findings.append("supplier acceptance record was received after it was accepted")
        if not supplier_ok or not order_ok or not timing_ok:
            return _result(
                bundle, policy, layers, INCONCLUSIVE, findings, conformance, order_digest, None,
                {
                    "record": acceptance_name,
                    "signature": layers["acceptance_signature"],
                    "order": layers["acceptance_order"],
                    "timing": layers["acceptance_timing"],
                    "received_at": received_at,
                    "accepted_at": instant,
                    "supplier_id": acceptance.get("supplier_id"),
                },
            )
        governing_name = "receipt-signing.json"
    else:
        governing_name, instant_field = INSTANTS[rule_name]
        governing_instant = receipts[governing_name].get(instant_field) if governing_name in receipts else None
        instant = governing_instant

    if governing_name not in receipts:
        findings.append(f"governing receipt {governing_name} is missing")
        return _result(bundle, policy, layers, INCONCLUSIVE, findings, conformance, order_digest, instant, acceptance)

    # Conformance is attributed to the receipt the rule governs. Both receipts
    # are reported, and any non-PASS answer on either is a finding, but only the
    # governed one can decide the answer: the other is evidence for the same
    # bundle and asking it the rule's question would answer about a different
    # artifact. `receipt-acceptance.json` is exactly that case, and since the
    # verifier learned to compare its decision with its own status it fails
    # conformance on its own terms.
    layers["conformance"] = (
        conformance[governing_name]["verdict"] or INCONCLUSIVE
        if governing_name in conformance
        else INCONCLUSIVE
    )
    for name, answer in conformance.items():
        if answer["verdict"] != PASS:
            qualifier = "" if name == governing_name else " (not the governed receipt; reported, not folded into this answer)"
            findings.append(
                f"{name}: conformance {answer['verdict']}{qualifier} — "
                f"{answer['failures'] or answer['undecidable']}"
            )

    governing = receipts[governing_name]
    layers["instant"] = instant

    authority = governing.get("authority")
    if not isinstance(authority, dict):
        return _result(bundle, policy, layers, INCONCLUSIVE, ["receipt carries no authority object"], conformance, order_digest, instant, acceptance)

    company_ok = verify_signature(authority, company_key)
    id_ok = authority.get("authorization_id") == nti_receipt.authority_id(authority)
    effect_ok = authority.get("approved_effect_digest") == order_digest == governing["action"]["payload_hash"]
    layers["authority_signature"] = PASS if company_ok else FAIL
    layers["authorization_id"] = PASS if id_ok else FAIL
    layers["authorised_effect"] = PASS if effect_ok else FAIL
    if not company_ok:
        findings.append("authority object does not carry a valid signature by the company authorizer")
    if not id_ok:
        findings.append("authority.authorization_id is not the digest of the authority object")
    if not effect_ok:
        findings.append("authority.approved_effect_digest, the order and action.payload_hash are not one value")

    revocation_path = bundle / "revocation.json"
    revocation = load(revocation_path) if revocation_path.exists() else None
    policy_verdict = PASS
    if revocation is not None:
        revocation_ok = verify_signature(revocation, company_key)
        names_this_authority = revocation.get("authorization_id") == authority.get("authorization_id")
        layers["revocation_signature"] = PASS if revocation_ok else FAIL
        if not revocation_ok or not names_this_authority:
            policy_verdict = FAIL
            findings.append("revocation statement is not a valid statement by the authorizer about this authority")
        withdrawn_at = revocation.get("revoked_at")
        if withdrawn_at is None:
            policy_verdict = max(policy_verdict, policy["on_withdrawal_time_unknown"], key=SEVERITY.__getitem__)
            findings.append("the authority was withdrawn but the statement does not say when, so before and after cannot be told apart")
        elif withdrawn_at <= instant:
            policy_verdict = max(policy_verdict, policy["on_authority_withdrawn_before_instant"], key=SEVERITY.__getitem__)
            findings.append(f"authority was withdrawn at {withdrawn_at}, before the instant this rule governs ({instant})")
        else:
            findings.append(f"authority was withdrawn at {withdrawn_at}, after the instant this rule governs ({instant}): the order did not arrive without authority")
    else:
        findings.append("no withdrawal statement accompanies this bundle")

    expires_at = authority.get("expires_at")
    if isinstance(expires_at, str) and expires_at <= instant:
        policy_verdict = max(policy_verdict, policy["on_authority_expired_before_instant"], key=SEVERITY.__getitem__)
        findings.append(f"authority expired at {expires_at}, before the instant this rule governs ({instant})")

    layers["policy"] = policy_verdict
    final = max(layers["conformance"], policy_verdict, key=SEVERITY.__getitem__)
    return _result(bundle, policy, layers, final, findings, conformance, order_digest, instant, acceptance)


def _result(bundle, policy, layers, final, findings, conformance, order_digest, instant, acceptance=None) -> dict:
    result = {
        "bundle": str(bundle.resolve().relative_to(ROOT)),
        "policy_id": policy.get("policy_id"),
        "evaluate_authority_at": policy.get("evaluate_authority_at"),
        "instant": instant,
        "order_digest": order_digest,
        "layers": layers,
        "conformance": conformance,
        "findings": findings,
        "final_verdict": final,
        "exit_code": EXIT[final],
    }
    if acceptance is not None:
        result["acceptance"] = acceptance
    return result


class Parser(argparse.ArgumentParser):
    """Usage errors exit 64, never 2: 2 is INCONCLUSIVE here, as in nti-conformance."""

    def error(self, message):
        self.print_usage(sys.stderr)
        print(f"{self.prog}: error: {message}", file=sys.stderr)
        raise SystemExit(64)


def main() -> int:
    parser = Parser()
    parser.add_argument("--policy", required=True)
    parser.add_argument("--bundle", default=str(HERE / "bundles"))
    parser.add_argument(
        "--acceptance",
        default=None,
        help="supplier acceptance record inside --bundle",
    )
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()

    policy = load(pathlib.Path(args.policy))
    if policy.get("schema") != "nti.emilia.authority-rule/1":
        print(f"refusing: {args.policy} is not an nti.emilia.authority-rule/1 document", file=sys.stderr)
        return 64
    if "evaluate_authority_at" not in policy:
        print("refusing: the policy does not name the instant it governs; this harness will not infer one from timestamps", file=sys.stderr)
        return 64

    result = evaluate(pathlib.Path(args.bundle), policy, args.acceptance)
    if args.json:
        print(json.dumps(result, indent=1))
    else:
        print(f"policy   {result['policy_id']}")
        print(f"instant  {result['instant']}  (from {result['evaluate_authority_at']})")
        print(f"order    sha256:{result['order_digest']}")
        print()
        for name, verdict in result["layers"].items():
            if name in ("instant",):
                continue
            print(f"  {name:22} {verdict}")
        for name, answer in result["conformance"].items():
            print(f"  {name:22} conformance {answer['verdict']} (exit {answer['exit']})")
        print()
        for finding in result["findings"]:
            print(f"  - {finding}")
        print()
        print(f"FINAL: {result['final_verdict']}")
    return result["exit_code"]


if __name__ == "__main__":
    raise SystemExit(main())
