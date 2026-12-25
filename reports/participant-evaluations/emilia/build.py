"""Build the EMILIA authorization-timing bundle.

One order, one timeline, two decision points. The company's authorization rule is
*not* in this file and is *not* derived from the timestamps: it lives in
policy/*.json and is supplied to evaluate.py as a separate input.

    python reports/participant-evaluations/emilia/build.py --force
    python reports/participant-evaluations/emilia/build.py --variant control --force

The control variant keeps the signing receipt and withdrawal fixed and writes two
supplier-signed acceptance records, at 10:00 and 10:30. The later record also
models an order received at 10:10 and accepted at 10:30, so receipt and
acceptance fall on opposite sides of the 10:15 withdrawal.

Private keys are generated per build and never written. The committed bundle is
therefore not reproducible byte for byte; it is verifiable byte for byte, which
is what a stranger needs.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import shutil
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "integrations" / "agentic-datacenter"))

import nti_algorithms  # noqa: E402
import nti_receipt  # noqa: E402
from ube_foundation import PqcKeyPair  # noqa: E402

BUNDLE = HERE / "bundles"
MISSING_WHEN = HERE / "bundles-missing-when"
CONTROL = HERE / "bundles-control"
CONTROL_MISSING = HERE / "bundles-control-missing-when"

ORDER = {
    "order_id": "PO-2027-0210-0001",
    "buyer": "org:emilia-example",
    "supplier": "org:supplier-a",
    "currency": "EUR",
    "amount": 4820,
    "lines": [{"sku": "VALVE-40", "qty": 40}, {"sku": "GASKET-12", "qty": 120}],
}

SIGNED_AT = "2027-02-10T10:00:00Z"
REVOKED_AT = "2027-02-10T10:15:00Z"
ACCEPTED_AT = "2027-02-10T10:30:00Z"
EXPIRES_AT = "2027-02-10T11:00:00Z"
AUTHORITY_ID = "authz:emilia:2027-02-10:0001"
RECEIPT_SIGNING = "7d1a2f60-0001-4000-8000-000000000001"
RECEIPT_ACCEPTANCE = "7d1a2f60-0002-4000-8000-000000000002"


def write(path: pathlib.Path, value) -> str:
    blob = json.dumps(value, indent=1, sort_keys=True, ensure_ascii=False) + "\n"
    path.write_text(blob, encoding="utf-8")
    return hashlib.sha256(blob.encode()).hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--force", action="store_true", help="overwrite the committed bundle")
    parser.add_argument(
        "--variant",
        choices=("complete", "missing-when", "control", "control-missing-when"),
        default="complete",
        help="missing-when drops the withdrawal time; control adds supplier acceptance records at 10:00 and 10:30",
    )
    args = parser.parse_args()
    control = args.variant.startswith("control")
    if args.variant == "missing-when":
        bundle = MISSING_WHEN
    elif args.variant == "control":
        bundle = CONTROL
    elif args.variant == "control-missing-when":
        bundle = CONTROL_MISSING
    else:
        bundle = BUNDLE
    if bundle.exists() and any(bundle.iterdir()) and not args.force:
        print(f"refusing: {bundle} is not empty; pass --force to rebuild")
        return 64

    effect = hashlib.sha256(nti_receipt.canonical_bytes(ORDER)).hexdigest()

    company_key, gate_key = PqcKeyPair(), PqcKeyPair()
    company = nti_algorithms.signer(company_key)
    gate = nti_algorithms.signer(gate_key)

    authority = nti_receipt.build_authority(
        authorizer_id="org:emilia-example:authority",
        approved_effect_digest=effect,
        signing_key=company_key,
        scope={"orders": ["create"], "amount_max": 5000, "currency": "EUR"},
        authorized_at=SIGNED_AT,
        expires_at=EXPIRES_AT,
    )

    def receipt(receipt_id: str, issued_at: str, recorded_at: str, reason: str, revoked: str | None):
        return nti_receipt.build_v5(
            action={
                "actor": "employee:anna@org:emilia-example",
                "capability_id": "cap:orders:create",
                "capability_token_ref": AUTHORITY_ID,
                "payload_hash": effect,
                "signer_id": "org:emilia-example:gate",
            },
            decision="Allow",
            observed_status={
                "reported_mode": "status_read",
                "reason_code": reason,
                "source_id": "status:emilia:authority-registry",
                "response_digest": hashlib.sha256(f"{AUTHORITY_ID}:{recorded_at}".encode()).hexdigest(),
                "revoked_at": revoked,
                "recorded_at": recorded_at,
            },
            authority=authority,
            signing_key=gate_key,
            receipt_id=receipt_id,
            issued_at=issued_at,
        )

    signing = receipt(RECEIPT_SIGNING, SIGNED_AT, "2027-02-10T09:58:00Z", "active", None)
    withdrawn = None if args.variant in ("missing-when", "control-missing-when") else REVOKED_AT

    revocation = {
        "schema": "nti.emilia.revocation/1",
        "authorization_id": authority["authorization_id"],
        "revoked_by": "org:emilia-example:authority",
        "reason": "employee left the company; purchasing rights withdrawn",
    }
    if withdrawn is not None:
        revocation["revoked_at"] = REVOKED_AT
    revocation["signature"] = {
        "alg": company.algorithm,
        "value": company.sign(nti_receipt.canonical_bytes(revocation)),
    }

    supplier_key = None
    if control:
        supplier_key = PqcKeyPair()
        supplier = nti_algorithms.signer(supplier_key)

        def acceptance_record(accepted_at: str, received_at: str) -> dict:
            record = {
                "schema": "nti.emilia.supplier-acceptance/1",
                "order_id": ORDER["order_id"],
                "order_digest": effect,
                "supplier_id": ORDER["supplier"],
                "received_at": received_at,
                "accepted_at": accepted_at,
                "signing_receipt_id": RECEIPT_SIGNING,
                "note": "synthetic supplier acceptance record; the key is supplier-controlled",
            }
            record["signature"] = {
                "alg": supplier.algorithm,
                "value": supplier.sign(nti_receipt.canonical_bytes(record)),
            }
            return record

        early_acceptance = acceptance_record(SIGNED_AT, "2027-02-10T09:55:00Z")
        late_acceptance = acceptance_record(ACCEPTED_AT, "2027-02-10T10:10:00Z")

    else:
        acceptance = receipt(RECEIPT_ACCEPTANCE, ACCEPTED_AT, "2027-02-10T10:29:00Z", "revoked", withdrawn)

    if bundle.exists():
        shutil.rmtree(bundle)
    (bundle / "keys").mkdir(parents=True)
    if control:
        digests = {
            "order.json": write(bundle / "order.json", ORDER),
            "authority.json": write(bundle / "authority.json", authority),
            "receipt-signing.json": write(bundle / "receipt-signing.json", signing),
            "acceptance-1000.json": write(bundle / "acceptance-1000.json", early_acceptance),
            "acceptance-1030.json": write(bundle / "acceptance-1030.json", late_acceptance),
            "revocation.json": write(bundle / "revocation.json", revocation),
        }
        key_pairs = (("company.pub", company_key), ("gate.pub", gate_key), ("supplier.pub", supplier_key))
    else:
        digests = {
            "order.json": write(bundle / "order.json", ORDER),
            "authority.json": write(bundle / "authority.json", authority),
            "receipt-signing.json": write(bundle / "receipt-signing.json", signing),
            "receipt-acceptance.json": write(bundle / "receipt-acceptance.json", acceptance),
            "revocation.json": write(bundle / "revocation.json", revocation),
        }
        key_pairs = (("company.pub", company_key), ("gate.pub", gate_key))
    for name, key in key_pairs:
        hexkey = key.public_key_hex() if hasattr(key, "public_key_hex") else key.public_key().hex()
        (bundle / "keys" / name).write_text(hexkey + "\n", encoding="utf-8")
        digests[f"keys/{name}"] = hashlib.sha256((hexkey + "\n").encode()).hexdigest()
    (bundle / "MANIFEST.sha256").write_text(
        "".join(f"{digests[name]}  {name}\n" for name in sorted(digests)), encoding="utf-8"
    )

    print(f"effect digest     {effect}")
    print(f"authorization_id  {authority['authorization_id']}")
    print(f"variant           {args.variant}")
    print(f"written to        {bundle.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
