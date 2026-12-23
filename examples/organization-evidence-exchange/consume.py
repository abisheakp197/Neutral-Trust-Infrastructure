"""Organization B: verify what arrived, without asking A anything.

B owns three things A cannot see: the set of issuers it accepts, the order it
actually placed, and the record of what it has already acted on. All three are
inputs here, and none of them come from the bundle.

    python consume.py --init-policy
    python consume.py --bundle run/bundles/clean.json
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import common
from common import ORDER

sys.path.insert(0, str(common.REPO / "packages" / "nti-three-domain"))

from nti_domain import receipts, replay, transport, verify  # noqa: E402

POLICY_SCHEMA = "org-beta.evidence-policy/1"
DEFAULT_POLICY = common.TRUST / "org-beta-policy.json"


def init_policy(retired_at: str | None = None) -> dict:
    """B's policy, built from keys B received out of band.

    The 2025 key is marked retired at the instant B was told it stopped being
    used for new receipts. The 2026 key is active. The unvetted key is
    deliberately absent, which is the whole of scenario D.
    """
    old = common.load_or_create_key("org-alpha-2025")
    new = common.load_or_create_key("org-alpha-2026")
    retired = retired_at or "2026-12-01T00:00:00Z"
    store = common.trust_store_for_b(
        [
            common.key_entry(old, status="retired", revoked_at=retired, superseded_by=receipts.key_id_of(new)),
            common.key_entry(new, status="active"),
        ]
    )
    policy = {
        "schema": POLICY_SCHEMA,
        "trust_store": store,
        "required_attachments": ["observation"],
        "replay_policy": "reject",
        "agreed_effect": ORDER,
        "note": (
            "agreed_effect is the order B placed. It is B's own record, and comparing the "
            "receipt against it is what stops a receipt for a different order being accepted."
        ),
    }
    common.write_json(DEFAULT_POLICY, policy)
    return policy


def load_policy(path: Path) -> dict:
    policy = common.read_json(path)
    if policy.get("schema") != POLICY_SCHEMA:
        raise SystemExit(f"{path} is not an {POLICY_SCHEMA} policy")
    return policy


def verify_bundle(bundle_path: Path, policy_path: Path, replay_policy: str | None = None,
                  replay_path: Path | None = None) -> verify.Result:
    policy = load_policy(policy_path)
    bundle = transport.read(bundle_path)

    expected = receipts.digest_of_effect(policy["agreed_effect"]) if policy.get("agreed_effect") else None
    store = replay.ReplayStore(
        replay_path or (common.STATE / f"org-beta-replay-{bundle_path.stem}.json"),
        policy=replay_policy or policy.get("replay_policy", "reject"),
    )

    # A receipt on its own is not the evidence B's policy asks for. If the
    # attachment B requires is absent, that is missing evidence, and the answer
    # is INCONCLUSIVE rather than a PASS on what did arrive.
    missing = [kind for kind in policy.get("required_attachments", []) if not bundle.attachments.get(kind)]

    result = verify.verify_receipt(
        receipt_path=common.write_json(common.RUN / "incoming" / f"{bundle_path.stem}.receipt.json",
                                       bundle.receipt),
        trust_store=policy["trust_store"],
        domain="org-to-org",
        expected_effect=expected,
        replay_store=store,
        effect_description="the order A says it fulfilled",
        observer=(bundle.attachments.get("observation") or {}).get("independent_source"),
        observed_effect_digest=(bundle.attachments.get("observation") or {}).get("independent_digest"),
    )
    if missing:
        result.layers.append(
            verify.Layer(
                "required_evidence",
                verify.INCONCLUSIVE,
                [
                    f"B's policy requires {', '.join(missing)}, and the bundle does not carry it: "
                    "the evidence is incomplete rather than wrong"
                ],
            )
        )
    return result


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Organization B verifies incoming evidence")
    parser.add_argument("--bundle", help="the bundle to verify")
    parser.add_argument("--policy", default=str(DEFAULT_POLICY))
    parser.add_argument("--init-policy", action="store_true", help="write B's policy from published keys")
    parser.add_argument("--replay-policy", choices=("reject", "warn", "allow"))
    parser.add_argument("--replay-state", help="override the replay store path")
    parser.add_argument("--json", action="store_true", dest="as_json")
    args = parser.parse_args(argv)
    common.ensure_dirs()

    if args.init_policy:
        policy = init_policy()
        print(f"organization B wrote its policy to {DEFAULT_POLICY}")
        print(f"  accepted issuers: {[i['issuer_id'] for i in policy['trust_store']['issuers']]}")
        print(f"  required attachments: {policy['required_attachments']}")
        print(f"  replay policy: {policy['replay_policy']}")
        if not args.bundle:
            return 0

    if not args.bundle:
        parser.error("--bundle is required unless --init-policy alone is used")

    bundle_path = Path(args.bundle)
    result = verify_bundle(
        bundle_path,
        Path(args.policy),
        args.replay_policy,
        Path(args.replay_state) if args.replay_state else None,
    )
    if args.as_json:
        print(json.dumps(result.as_dict(), indent=2, sort_keys=True))
    else:
        result.render()
    result.save(common.REPORTS / f"{bundle_path.stem}.verdict.json")
    return result.exit_code


if __name__ == "__main__":
    sys.exit(main())
