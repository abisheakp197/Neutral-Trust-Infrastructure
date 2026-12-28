#!/usr/bin/env python3
"""End-to-end demonstration of the synthetic NTI x Browserbase integration.

    python demo.py

For every case in cases.json the demo builds an export, runs receiver.py in a
separate process, and compares the verdict, exit code, reliance decision and
the layer that should carry the refusal with the pinned expectation.

The evidence is synthetic and says so. No Browserbase API is called.
"""
from __future__ import annotations

import copy
import json
import shutil
import subprocess
import sys
from pathlib import Path

from nti_conformance.canonical import canonical_bytes, sha256_hex

import common
import make_receiver_policy
import produce
import synthetic_producer
from nti_domain import delegation, transport

HERE = Path(__file__).resolve().parent
WORK = HERE / "run"
CASES = json.loads((HERE / "cases.json").read_text(encoding="utf-8"))


def run_receiver(case: str, *, bundle: Path, policy: Path, now_ms: int) -> tuple[int, dict]:
    receiver_dir = WORK / "cases" / case / "receiver"
    receiver_dir.mkdir(parents=True, exist_ok=True)
    report_path = receiver_dir / "report.json"
    command = [
        sys.executable,
        str(HERE / "receiver.py"),
        "--bundle",
        str(bundle),
        "--policy",
        str(policy),
        "--replay-state",
        str(receiver_dir / "replay.json"),
        "--now-ms",
        str(now_ms),
        "--report",
        str(report_path),
        "--json",
    ]
    completed = subprocess.run(command, cwd=HERE, capture_output=True, text=True, timeout=600)
    if not completed.stdout.strip().startswith("{"):
        raise SystemExit(
            f"[{case}] receiver produced no JSON (exit {completed.returncode})\n"
            f"{completed.stdout}\n{completed.stderr}"
        )
    return completed.returncode, json.loads(completed.stdout)


def rewrite_bundle(
    source: Path,
    destination: Path,
    *,
    mutate_receipt=None,
    mutate_attachments=None,
    drop_observation: bool = False,
) -> Path:
    """Read a bundle, apply a change, and rebuild the envelope's content id.

    Rebuilding the envelope is the stronger tamper case: it shows that the
    receipt's own digest and signature, not the transport checksum, catch it.
    """
    bundle = transport.read(source)
    receipt = copy.deepcopy(bundle.receipt)
    attachments = copy.deepcopy(bundle.attachments)
    if mutate_receipt is not None:
        mutate_receipt(receipt)
    if drop_observation:
        attachments.pop("observation", None)
    if mutate_attachments is not None:
        mutate_attachments(attachments)
    rebuilt = transport.Bundle(
        domain=bundle.domain,
        receipt=receipt,
        attachments=attachments,
        created_at=bundle.created_at,
        producer=bundle.producer,
    )
    destination.parent.mkdir(parents=True, exist_ok=True)
    rebuilt.write(destination)
    return destination


def main() -> int:
    if WORK.exists():
        shutil.rmtree(WORK)
    WORK.mkdir(parents=True)

    # One valid producer export is the base for most failure shapes.
    valid = produce.produce_case(WORK / "cases" / "valid" / "producer", case_name="valid")
    valid_policy_dir = WORK / "cases" / "valid" / "receiver"
    valid_policy_path = valid_policy_dir / "policy.json"
    make_receiver_policy.write_policy(
        valid_policy_path, make_receiver_policy.build_policy(valid["published_keys"])
    )

    rows: list[dict] = []
    failures = 0

    def record(case: str, code: int, report: dict) -> None:
        nonlocal failures
        expected = CASES[case]
        layer_name = expected.get("must_fail_layer")
        layer_verdict = None
        if layer_name:
            layer_verdict = (report.get("layers", {}).get(layer_name) or {}).get("verdict")
        ok = (
            report.get("final_verdict") == expected["final_verdict"]
            and code == expected["exit"]
            and report.get("reliance", {}).get("decision") == expected["reliance"]
            and (layer_name is None or layer_verdict == expected["final_verdict"])
        )
        failures += 0 if ok else 1
        rows.append(
            {
                "case": case,
                "final_verdict": report.get("final_verdict"),
                "exit": code,
                "reliance": report.get("reliance", {}).get("decision"),
                "expected": expected["final_verdict"],
                "must_fail_layer": layer_name,
                "layer_verdict": layer_verdict,
                "ok": ok,
                "report": str(WORK / "cases" / case / "receiver" / "report.json"),
            }
        )

    # 1. valid evidence
    code, report = run_receiver(
        "valid",
        bundle=valid["bundle_path"],
        policy=valid_policy_path,
        now_ms=synthetic_producer.NOW_MS,
    )
    record("valid", code, report)

    # 2. modified evidence: change the page text AND update the declared content
    # digest to match, then rebuild the envelope. Only the receipt's root-bound
    # digest can catch this.
    modified_bundle = WORK / "cases" / "modified-evidence" / "bundle.json"

    def tamper_evidence(attachments: dict) -> None:
        evidence = attachments["observation"]
        evidence["content"]["text"] += " [modified after the receipt was signed]"
        evidence["digests"]["content_sha256"] = sha256_hex(canonical_bytes(evidence["content"]))

    rewrite_bundle(
        valid["bundle_path"],
        modified_bundle,
        mutate_attachments=tamper_evidence,
    )
    code, report = run_receiver(
        "modified-evidence",
        bundle=modified_bundle,
        policy=valid_policy_path,
        now_ms=synthetic_producer.NOW_MS,
    )
    record("modified-evidence", code, report)

    # 3. missing evidence: no observation attachment at all.
    missing_bundle = WORK / "cases" / "missing-evidence" / "bundle.json"
    rewrite_bundle(valid["bundle_path"], missing_bundle, drop_observation=True)
    code, report = run_receiver(
        "missing-evidence",
        bundle=missing_bundle,
        policy=valid_policy_path,
        now_ms=synthetic_producer.NOW_MS,
    )
    record("missing-evidence", code, report)

    # 4. invalid signature: tamper the signature and rebuild the envelope.
    invalid_bundle = WORK / "cases" / "invalid-signature" / "bundle.json"

    def tamper_signature(receipt: dict) -> None:
        value = receipt["signature"]["value"]
        receipt["signature"]["value"] = ("A" if value[0] != "A" else "B") + value[1:]

    rewrite_bundle(valid["bundle_path"], invalid_bundle, mutate_receipt=tamper_signature)
    code, report = run_receiver(
        "invalid-signature",
        bundle=invalid_bundle,
        policy=valid_policy_path,
        now_ms=synthetic_producer.NOW_MS,
    )
    record("invalid-signature", code, report)

    # 5. identity mismatch: everything is genuinely signed and bound, but the
    # agent is not the identity the receiver expects for this task.
    other = produce.produce_case(
        WORK / "cases" / "identity-mismatch" / "producer",
        case_name="identity-mismatch",
        actor=synthetic_producer.OTHER_AGENT_ACTOR,
        receipt_id="rcpt-browserbase-synthetic-other",
    )
    other_policy_path = WORK / "cases" / "identity-mismatch" / "receiver" / "policy.json"
    make_receiver_policy.write_policy(
        other_policy_path, make_receiver_policy.build_policy(other["published_keys"])
    )
    code, report = run_receiver(
        "identity-mismatch",
        bundle=other["bundle_path"],
        policy=other_policy_path,
        now_ms=synthetic_producer.NOW_MS,
    )
    record("identity-mismatch", code, report)

    # 6. delegation mismatch: the receipt is genuine, but the delegation
    # presented is a different signed delegation than the one it references.
    delegation_bundle = WORK / "cases" / "delegation-mismatch" / "bundle.json"
    alternative = synthetic_producer.delegation_document(
        delegation_id="dlg-browserbase-synthetic-other",
        delegate=synthetic_producer.AGENT_ACTOR,
        authorization_id=valid["authorization"]["id"],
    )
    alternative_signed = delegation.sign(alternative, key=valid["planner_key"])
    rewrite_bundle(
        valid["bundle_path"],
        delegation_bundle,
        mutate_attachments=lambda attachments: attachments.__setitem__("delegation", alternative_signed),
    )
    code, report = run_receiver(
        "delegation-mismatch",
        bundle=delegation_bundle,
        policy=valid_policy_path,
        now_ms=synthetic_producer.NOW_MS,
    )
    record("delegation-mismatch", code, report)

    # 7. expired authority: the same valid bundle, verified after expiry.
    code, report = run_receiver(
        "expired-authority",
        bundle=valid["bundle_path"],
        policy=valid_policy_path,
        now_ms=synthetic_producer.LATER_MS,
    )
    record("expired-authority", code, report)

    # 8. revoked authority: receiver policy withdraws the delegated authority.
    revoked_policy_path = WORK / "cases" / "revoked-authority" / "receiver" / "policy.json"
    make_receiver_policy.write_policy(
        revoked_policy_path,
        make_receiver_policy.build_policy(
            valid["published_keys"],
            policy_id="receiver:synthetic-browser-evaluation:2026-12:revoked",
            revoked_authority_ids=[synthetic_producer.DELEGATION_ID],
        ),
    )
    code, report = run_receiver(
        "revoked-authority",
        bundle=valid["bundle_path"],
        policy=revoked_policy_path,
        now_ms=synthetic_producer.NOW_MS,
    )
    record("revoked-authority", code, report)

    width = max(len(row["case"]) for row in rows) + 2
    print(f"{'case':<{width}} {'final':<13} {'exit':<5} {'reliance':<22} {'expected':<13} status")
    print("-" * (width + 66))
    for row in rows:
        print(
            f"{row['case']:<{width}} {row['final_verdict']:<13} {row['exit']:<5} "
            f"{row['reliance']:<22} {row['expected']:<13} "
            f"{'ok' if row['ok'] else 'MISMATCH'}"
        )

    valid_report = common.read_json(WORK / "cases" / "valid" / "receiver" / "report.json")
    basis = valid_report["evidence_basis"]
    print("\nEvidence basis for the valid case")
    print(
        f"  synthetic: {basis['synthetic']['declared']} "
        f"(data_origin={basis['synthetic']['data_origin']}, provider={basis['synthetic']['provider']})"
    )
    print("  asserted: browser execution events and page content; observed execution effect")
    print(
        "  independently verified: "
        + ", ".join(item["check"] for item in basis["independently_verified"])
    )
    print("  reliance decision:", valid_report["reliance"]["decision"])
    print("\nWhat a PASS does not establish (from the receiver report)")
    for item in valid_report["reliance"]["what_a_pass_does_not_establish"][:4]:
        print(f"  - {item}")

    common.write_json(
        WORK / "summary.json",
        {
            "schema": "nti.browserbase.demo-summary/1",
            "synthetic": True,
            "note": synthetic_producer.SYNTHETIC_STATEMENT,
            "cases": rows,
            "failures": failures,
        },
    )

    print(f"\n{'all cases behaved as expected' if not failures else f'{failures} case(s) did not'}")
    return 0 if not failures else 1


if __name__ == "__main__":
    sys.exit(main())
