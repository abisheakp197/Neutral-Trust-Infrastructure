"""Organization A: perform the operation, sign a receipt, hand over a bundle.

A knows its own key and its own audit log. It knows nothing about B's trust
policy, and it must not: a producer that shapes evidence to the verifier's
expectations is not producing evidence.

    python produce.py --scenario clean
    python produce.py --scenario all
"""

from __future__ import annotations

import argparse
import json
import sys

import common
from common import ORDER

SCENARIOS = ("clean", "modified", "missing-evidence", "untrusted", "replay", "rotation")


def scenario_clean() -> tuple[str, dict]:
    key = common.load_or_create_key("org-alpha-2026")
    receipt = common.build_receipt(key=key, receipt_id="5f2c1a10-1000-4000-8000-000000000001")
    return "clean", common.bundle_for(receipt).as_dict()


def scenario_modified() -> tuple[str, dict]:
    """The same receipt, with the order changed after signing.

    A does not do this. The scenario exists so B has something to refuse, and it
    is built by editing the bytes rather than by signing the wrong thing: the
    second case is what `--expected-payload-hash` catches, and both are covered.
    """
    key = common.load_or_create_key("org-alpha-2026")
    receipt = common.build_receipt(key=key, receipt_id="5f2c1a10-1000-4000-8000-000000000002")
    tampered = json.loads(json.dumps(receipt))
    tampered["action"]["payload_hash"] = "0" * 64
    # The bundle is built around the tampered receipt, so its own checksum is
    # consistent and the only thing wrong is the signature. A bundle whose
    # checksum also fails would test the transport, not the receipt.
    return "modified", common.bundle_for(tampered).as_dict()


def scenario_missing_evidence() -> tuple[str, dict]:
    """A receipt whose own status provenance is empty, and a bundle with no observation.

    Two kinds of missing evidence at once, because they fail in different layers:
    the receipt's authority layer cannot adjudicate a status that names no
    source, and B's own policy requires an observation attachment that is absent.
    """
    key = common.load_or_create_key("org-alpha-2026")
    receipt = common.build_receipt(
        key=key,
        receipt_id="5f2c1a10-1000-4000-8000-000000000003",
        omit_status_provenance=True,
    )
    return "missing-evidence", common.bundle_for(receipt, attachments={}).as_dict()


def scenario_untrusted() -> tuple[str, dict]:
    """A receipt signed by a key B was never told about.

    The signature is genuine: `demo.py` shows the same bytes passing under the
    raw key, which is the point. Mathematically valid is not the same as
    accepted, and only a trust store can tell the two apart.
    """
    rogue = common.load_or_create_key("org-gamma-unvetted")
    receipt = common.build_receipt(key=rogue, receipt_id="5f2c1a10-1000-4000-8000-000000000004")
    # The receipt still claims to be org:alpha, which is what makes it an attack
    # rather than a mistake: the signer_id is a claim, and the key decides.
    return "untrusted", common.bundle_for(receipt).as_dict()


def scenario_replay() -> tuple[str, dict]:
    """One bundle, delivered twice. B decides what that means."""
    key = common.load_or_create_key("org-alpha-2026")
    receipt = common.build_receipt(key=key, receipt_id="5f2c1a10-1000-4000-8000-000000000005")
    return "replay", common.bundle_for(receipt).as_dict()


def scenario_rotation() -> dict[str, dict]:
    """Three receipts around one key rotation, to show what retirement does.

    The old key is retired at a stated instant. A receipt dated before it still
    verifies, a receipt dated after it is refused, and the receipt signed by the
    new key verifies because B was given that key too.
    """
    old = common.load_or_create_key("org-alpha-2025")
    new = common.load_or_create_key("org-alpha-2026")
    retired_at = "2026-12-01T00:00:00Z"
    return {
        "rotation-before": common.bundle_for(
            common.build_receipt(key=old, receipt_id="5f2c1a10-1000-4000-8000-000000000006",
                                 issued_at="2026-11-15T09:00:00Z", recorded_at="2026-11-15T09:00:00Z")
        ).as_dict(),
        "rotation-after": common.bundle_for(
            common.build_receipt(key=old, receipt_id="5f2c1a10-1000-4000-8000-000000000007",
                                 issued_at="2026-12-10T09:00:00Z", recorded_at="2026-12-10T09:00:00Z")
        ).as_dict(),
        "rotation-new-key": common.bundle_for(
            common.build_receipt(key=new, receipt_id="5f2c1a10-1000-4000-8000-000000000008",
                                 issued_at="2026-12-11T09:00:00Z", recorded_at="2026-12-11T09:00:00Z")
        ).as_dict(),
    }, retired_at


def write_bundle(name: str, document: dict) -> str:
    path = common.write_json(common.BUNDLES / f"{name}.json", document)
    return str(path.relative_to(common.HERE))


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Organization A produces evidence")
    parser.add_argument("--scenario", default="all", choices=(*SCENARIOS, "all"))
    args = parser.parse_args(argv)
    common.ensure_dirs()

    wanted = SCENARIOS if args.scenario == "all" else (args.scenario,)
    written = []
    if "clean" in wanted:
        written.append(write_bundle(*scenario_clean()))
    if "modified" in wanted:
        written.append(write_bundle(*scenario_modified()))
    if "missing-evidence" in wanted:
        written.append(write_bundle(*scenario_missing_evidence()))
    if "untrusted" in wanted:
        written.append(write_bundle(*scenario_untrusted()))
    if "replay" in wanted:
        written.append(write_bundle(*scenario_replay()))
    if "rotation" in wanted:
        bundles, retired_at = scenario_rotation()
        for name, document in bundles.items():
            written.append(write_bundle(name, document))
        common.write_json(common.STATE / "rotation.json", {"retired_at": retired_at})

    # The public keys B needs are published, not pushed: a real deployment moves
    # them out of band, and this directory stands in for that channel.
    for name in ("org-alpha-2025", "org-alpha-2026", "org-gamma-unvetted"):
        common.public_key_file(name)

    print(f"organization A produced {len(written)} bundles in {common.BUNDLES}")
    for path in written:
        print(f"  {path}")
    print(f"the order that was acted on: {json.dumps(ORDER, sort_keys=True)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
