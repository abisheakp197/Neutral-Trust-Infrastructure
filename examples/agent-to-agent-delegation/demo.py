"""Agent-to-agent delegation, end to end, with its expected results.

    python demo.py

Every case is produced by the agents, verified by an independent verifier, and
compared with the verdict it is supposed to demonstrate. A case that lands
elsewhere makes this exit non-zero.
"""

from __future__ import annotations

import json
import subprocess
import sys
from dataclasses import dataclass

import common

PYTHON = sys.executable
HERE = common.HERE

sys.path.insert(0, str(common.REPO / "packages" / "nti-three-domain"))

from nti_domain import transport, verify  # noqa: E402

LATER_MS = common.NOW_MS + 7_200_000


@dataclass
class Case:
    name: str
    expected: str
    note: str
    bundle: str | None = None
    refusal: str | None = None
    now_ms: int | None = None
    replay_state: str | None = None
    expected_layer: str | None = None
    expected_layer_verdict: str | None = None


CASES = [
    Case("bound", "PASS", "delegation, authorisation and receipt all agree",
         bundle="bound.bundle.json", expected_layer="authorization",
         expected_layer_verdict="PASS"),
    Case("without-authorization", "INCONCLUSIVE", "nobody signed for this step, so nothing ran",
         refusal="without-authorization.refusal.json",
         expected_layer="execution_evidence", expected_layer_verdict="INCONCLUSIVE"),
    Case("authorization-for-another-action", "INCONCLUSIVE",
         "the approval names 10 units, the delegation asks for 2400",
         refusal="authorization-for-another-action.refusal.json"),
    Case("expired", "INCONCLUSIVE", "the delegation had expired when it arrived",
         refusal="expired.refusal.json"),
    Case("wrong-delegate", "INCONCLUSIVE", "the delegation names a different agent",
         refusal="wrong-delegate.refusal.json"),
    Case("multistep", "PASS", "planner -> executor -> helper, each step narrower",
         bundle="multistep.bundle.json"),
    Case("chain-too-wide", "INCONCLUSIVE", "a sub-delegation that widens its parent is refused",
         refusal="chain-too-wide.refusal.json"),
    Case("beyond-authority", "FAIL", "a broken agent executed 9000 units under a 2400 unit approval",
         bundle="beyond-authority.bundle.json", expected_layer="authorization",
         expected_layer_verdict="FAIL"),
    Case("stale", "FAIL", "the same valid receipt, verified after the delegation expired",
         bundle="bound.bundle.json", now_ms=LATER_MS,
         replay_state="run/state/demo-stale.json",
         expected_layer="delegation_scope", expected_layer_verdict="FAIL"),
    Case("replayed", "PASS", "first verification of the bound receipt",
         bundle="bound.bundle.json", replay_state="run/state/demo-replay.json"),
    Case("replayed", "FAIL", "the same receipt verified again",
         bundle="bound.bundle.json", replay_state="run/state/demo-replay.json",
         expected_layer="replay", expected_layer_verdict="FAIL"),
    Case("unsigned-delegation", "INCONCLUSIVE", "a delegation nobody signed is a permission nobody granted",
         refusal="unsigned-delegation.refusal.json",
         expected_layer="execution_evidence", expected_layer_verdict="INCONCLUSIVE"),
    Case("tampered-delegation", "FAIL", "signed, then widened after signing; the receipt cannot save it",
         bundle="tampered-delegation.bundle.json", expected_layer="delegation_signature",
         expected_layer_verdict="FAIL"),
    Case("forged-authorization", "FAIL", "the authorisation's signature was altered",
         bundle="forged.bundle.json", expected_layer="authorization",
         expected_layer_verdict="FAIL"),
]


def run(command):
    return subprocess.run(command, cwd=HERE, capture_output=True, text=True, timeout=600)


def reset_outputs() -> None:
    for path in (common.REQUESTS, common.EVIDENCE, common.REPORTS, common.RUN / "state",
                 common.RUN / "incoming"):
        if path.exists():
            for item in path.glob("*"):
                if item.is_file():
                    item.unlink()


def make_forged_bundle() -> None:
    """A bundle whose receipt is genuine and whose authorisation is not.

    The envelope is rebuilt so its own checksum is consistent: the forgery is in
    the separately signed authorisation, which is the only place it could be.
    """
    source = common.read_json(common.EVIDENCE / "bound.bundle.json")
    forged = json.loads(json.dumps(source))
    value = forged["attachments"]["authorizations"][0]["signature"]["value"]
    forged["attachments"]["authorizations"][0]["signature"]["value"] = (
        ("A" if value[0] != "A" else "B") + value[1:]
    )
    rebuilt = transport.Bundle(
        domain="agent-to-agent",
        receipt=forged["receipt"],
        attachments=forged["attachments"],
        created_at=source["created_at"],
        producer=source["provenance"]["producer"],
    )
    rebuilt.write(common.EVIDENCE / "forged.bundle.json")


def verdict_for(case: Case) -> dict:
    if case.refusal:
        completed = run([PYTHON, "verify_execution.py", "--bundle",
                         str(common.EVIDENCE / case.refusal), "--json"])
    else:
        command = [PYTHON, "verify_execution.py", "--bundle",
                   str(common.EVIDENCE / case.bundle), "--json"]
        if case.now_ms:
            command += ["--now-ms", str(case.now_ms)]
        if case.replay_state:
            command += ["--replay-state", case.replay_state]
        completed = run(command)
    if not completed.stdout.strip().startswith("{"):
        raise SystemExit(f"{case.name}: no JSON\n{completed.stdout}\n{completed.stderr}")
    return json.loads(completed.stdout)


def main() -> int:
    common.ensure_dirs()
    reset_outputs()
    print("1. agent A delegates, and the approver signs one step")
    print(run([PYTHON, "delegate.py", "--scenario", "all"]).stdout.strip())

    print("\n2. agent B evaluates, then acts, then signs")
    executed = run([PYTHON, "execute.py", "--scenario", "all", "--simulate-noncompliant-agent"])
    print(executed.stdout.strip())
    make_forged_bundle()

    print("\n3. an independent verifier checks the resulting evidence")
    failures = 0
    rows = []
    for case in CASES:
        payload = verdict_for(case)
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

    print("\n4. what the PASS case rests on")
    bound = common.read_json(common.REPORTS / "bound.bundle.verdict.json")
    authorization_layer = bound["layers"]["authorization"]
    print(f"  authorisation bound: {authorization_layer['detail']['authorization_id']}")
    print(f"  expected effect:     {authorization_layer['detail']['expected_effect']}")
    print(f"  receipt commits to:  {bound['evidence']['effect']['digest']}")
    print(f"  effect status:       {bound['evidence']['effect']['status']}")
    print(
        "  the authorisation is a separate document, signed by a person with Ed25519, naming these\n"
        "  exact arguments once. The receipt cannot stand in for it, and neither can its signature."
    )

    print("\n5. what happens without that document")
    without = common.read_json(common.REPORTS / "without-authorization.refusal.verdict.json")
    refusal = without["layers"]["execution_evidence"]["detail"]
    print(f"  the delegate refused: {refusal['why']}")
    print(f"  {refusal['detail']}")

    print(f"\n{'all cases behaved as expected' if not failures else f'{failures} case(s) did not'}")
    return 0 if not failures else 1


if __name__ == "__main__":
    sys.exit(main())
