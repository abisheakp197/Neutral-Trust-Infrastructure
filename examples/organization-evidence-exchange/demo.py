"""The two-organization demonstration, end to end, with its expected results.

    python demo.py

Each case is produced by Organization A, verified by Organization B, and the
verdict is compared with what the case is supposed to show. A case that does not
land where it should makes this script exit non-zero: a demonstration that only
prints is a demonstration that can quietly stop demonstrating anything.
"""

from __future__ import annotations

import json
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

import common
from common import ORDER

PYTHON = sys.executable
HERE = common.HERE


@dataclass
class Case:
    name: str
    expected: str
    bundle: str
    note: str
    replay_policy: str | None = None
    replay_state: str | None = None
    expected_layer: str | None = None
    expected_layer_verdict: str | None = None


CASES = [
    Case("clean", "PASS", "clean.json", "a well formed receipt from an accepted issuer"),
    Case("modified", "FAIL", "modified.json", "the effect digest was changed after signing",
         expected_layer="integrity", expected_layer_verdict="FAIL"),
    Case("missing-evidence", "INCONCLUSIVE", "missing-evidence.json",
         "the bundle omits the observation B requires, and the status names no source",
         expected_layer="required_evidence", expected_layer_verdict="INCONCLUSIVE"),
    Case("untrusted", "FAIL", "untrusted.json", "signed by a key B was never told about",
         expected_layer="issuer_trust", expected_layer_verdict="FAIL"),
    Case("replay", "PASS", "replay.json", "first delivery",
         replay_state="run/state/demo-replay.json"),
    Case("replay", "FAIL", "replay.json", "second delivery of the same receipt",
         replay_state="run/state/demo-replay.json",
         expected_layer="replay", expected_layer_verdict="FAIL"),
    Case("replay-warn", "PASS", "replay.json", "second delivery under a warn policy",
         replay_policy="warn", replay_state="run/state/demo-replay-warn.json"),
    Case("rotation-before", "PASS", "rotation-before.json",
         "signed by the old key before it was retired"),
    Case("rotation-after", "FAIL", "rotation-after.json",
         "signed by the old key after it was retired",
         expected_layer="issuer_trust", expected_layer_verdict="FAIL"),
    Case("rotation-new-key", "PASS", "rotation-new-key.json", "signed by the replacement key"),
]


def run(command: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(command, cwd=HERE, capture_output=True, text=True)


def verdict_for(bundle: str, case: Case) -> tuple[str, dict]:
    command = [
        PYTHON, "consume.py",
        "--bundle", f"run/bundles/{bundle}",
        "--json",
    ]
    if case.replay_policy:
        command += ["--replay-policy", case.replay_policy]
    if case.replay_state:
        command += ["--replay-state", case.replay_state]
    completed = run(command)
    if not completed.stdout.strip().startswith("{"):
        raise SystemExit(f"{case.name}: consumer produced no JSON\n{completed.stdout}\n{completed.stderr}")
    return completed.stdout, json.loads(completed.stdout)


def show_that_the_untrusted_signature_is_nevertheless_valid() -> str:
    """The point of case D, stated with evidence rather than in prose."""
    bundle = json.loads((common.BUNDLES / "untrusted.json").read_text(encoding="utf-8"))
    receipt_path = common.write_json(common.RUN / "incoming" / "untrusted-direct.json", bundle["receipt"])
    key_hex = (common.KEYS / "org-gamma-unvetted.pub").read_text(encoding="utf-8").strip()
    from nti_domain import verify

    report = verify.run_conformance(receipt_path, key_hex)
    return (
        f"the same bytes verify under the key that signed them "
        f"(integrity {report.get('integrity_verdict')}), and B still refuses them because that key "
        f"is not in B's policy"
    )


def reset_outputs() -> None:
    """A demonstration that starts from yesterday's state proves nothing.

    The receiver's replay memory is part of the state, so it is cleared here
    rather than being left to make the first case look like a replay.
    """
    for path in (common.BUNDLES, common.REPORTS, common.STATE, common.RUN / "incoming"):
        if path.exists():
            for item in path.glob("*"):
                item.unlink() if item.is_file() else None


def main() -> int:
    common.ensure_dirs()
    reset_outputs()
    print("1. organization A produces evidence")
    produced = run([PYTHON, "produce.py", "--scenario", "all"])
    if produced.returncode != 0:
        print(produced.stdout, produced.stderr)
        return 1
    print(produced.stdout.strip())

    print("\n2. organization B states its policy")
    policy = run([PYTHON, "consume.py", "--init-policy"])
    print(policy.stdout.strip())

    print("\n3. organization B verifies each bundle")
    failures = 0
    rows = []
    for case in CASES:
        raw, payload = verdict_for(case.bundle, case)
        actual = payload["final_verdict"]
        ok = actual == case.expected
        if case.expected_layer:
            layer = payload["layers"].get(case.expected_layer) or {}
            ok = ok and layer.get("verdict") == case.expected_layer_verdict
        failures += 0 if ok else 1
        rows.append((case.name, actual, case.expected, "ok" if ok else "MISMATCH", case.note))

    width = max(len(row[0]) for row in rows) + 2
    for name, actual, expected, status, note in rows:
        print(f"  {name:<{width}} {actual:<13} expected {expected:<13} {status:<9} {note}")

    print("\n4. why the untrusted case is not a signature failure")
    print(f"  {show_that_the_untrusted_signature_is_nevertheless_valid()}")

    print("\n5. what the clean case does and does not establish")
    clean = json.loads((common.REPORTS / "clean.verdict.json").read_text(encoding="utf-8"))
    print(f"  agreed order:      {json.dumps(ORDER, sort_keys=True)}")
    print(f"  receipt commits to: {clean['evidence']['effect']['digest']}")
    print(f"  effect status:      {clean['evidence']['effect']['status']}")
    print(
        "  a PASS means the bytes are intact, the issuer is one B accepts, the receipt commits to\n"
        "  the order B placed, and B had not already acted on it. It does not mean B observed the\n"
        "  delivery: the only account of that in the bundle is A's own, and it is labelled as such."
    )

    print(f"\n{'all cases behaved as expected' if not failures else f'{failures} case(s) did not'}")
    return 0 if not failures else 1


if __name__ == "__main__":
    sys.exit(main())
