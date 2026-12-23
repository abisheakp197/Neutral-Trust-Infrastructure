"""Machine-to-machine delivery and reconciliation, end to end.

    python demo.py

A provider runs a job and signs a receipt. An independent meter measures what
was consumed. The consumer reconciles the two against the contract it wrote
before either happened. The cases cover agreement, shortfall, substitution, a
claim with nothing behind it, and a contradiction.

Nothing in here moves money, and nothing claims to.
"""

from __future__ import annotations

import json
import subprocess
import sys
from dataclasses import dataclass

import common

PYTHON = sys.executable
HERE = common.HERE


@dataclass
class Case:
    name: str
    expected: str
    note: str


CASES = [
    Case("clean", "MATCHED", "claim, observation and contract agree"),
    Case("quantity-short", "MISMATCH", "1000 units delivered against a 2400 unit contract"),
    Case("output-mismatch", "MISMATCH", "the artifact that arrived is not the one the receipt names"),
    Case("no-observation", "UNVERIFIED", "the provider's own account, with nothing behind it"),
    Case("dispute", "DISPUTED", "the provider claims 2400, the meter measured 1000"),
]


def run(script, *args):
    return subprocess.run([PYTHON, script, *args], cwd=HERE, capture_output=True, text=True, timeout=600)


def reset_outputs() -> None:
    for path in (common.ORDERS, common.EVIDENCE, common.REPORTS, common.STATE, common.RUN / "incoming"):
        if path.exists():
            for item in path.glob("*"):
                if item.is_file():
                    item.unlink()


def main() -> int:
    common.ensure_dirs()
    reset_outputs()

    print("1. the consumer states the contract, and the provider runs the jobs")
    print(run("provider.py", "--scenario", "all").stdout.strip())

    print("\n2. an independent meter measures what was consumed")
    print(run("meter.py", "--scenario", "all").stdout.strip())

    print("\n3. the consumer reconciles")
    failures = 0
    rows = []
    for case in CASES:
        completed = run("reconcile.py", "--scenario", case.name, "--json")
        payload = json.loads(completed.stdout)
        ok = payload["state"] == case.expected
        failures += 0 if ok else 1
        rows.append((case.name, payload["state"], case.expected, "ok" if ok else "MISMATCH", case.note))

    width = max(len(row[0]) for row in rows) + 2
    for name, actual, expected, status, note in rows:
        print(f"  {name:<{width}} {actual:<11} expected {expected:<11} {status:<9} {note}")

    print("\n4. idempotency: the same request submitted twice")
    ledger = common.read_json(common.STATE / "provider-ledger.json")
    entry = ledger["requests"]["req-2026-12-22-0001"]
    print(f"  request req-2026-12-22-0001 ran {entry['job_runs']} time(s) for {len(ledger['requests'])} requests")
    print(f"  the replay of that request was answered with receipt {entry['receipt_id']}, not a second job")

    print("\n5. replay of the evidence itself")
    state = common.RUN / "state" / "demo-replay.json"
    if state.exists():
        state.unlink()
    first = run("reconcile.py", "--scenario", "clean", "--json", "--replay-state", str(state))
    second = run("reconcile.py", "--scenario", "clean", "--json", "--replay-state", str(state))
    first_state = json.loads(first.stdout)["state"]
    second_payload = json.loads(second.stdout)
    print(f"  first reconciliation:  {first_state}")
    print(f"  second reconciliation: {second_payload['state']} "
          f"(replay layer {second_payload['verification']['layers']['replay']['verdict']})")
    if first_state != "MATCHED" or second_payload["state"] == "MATCHED":
        failures += 1
        print("  MISMATCH: a replayed receipt was reconciled as if it were new")

    print("\n6. the four kinds of fact, kept apart")
    clean = common.read_json(common.REPORTS / "clean.reconciliation.json")
    for label, fact in clean["facts"].items():
        source = fact.get("source") or "-"
        print(f"  {label:<26} basis={fact['basis']:<26} source={source}")
    print(f"  settlement performed: {clean['settlement']['performed']}")
    print(
        "  MATCHED means the verified claim and the verified observation agree with the contract.\n"
        "  It does not mean the results were useful, and it does not settle anything."
    )

    print(f"\n{'all cases behaved as expected' if not failures else f'{failures} case(s) did not'}")
    return 0 if not failures else 1


if __name__ == "__main__":
    sys.exit(main())
