#!/usr/bin/env python3
"""Tests for the synthetic NTI x Browserbase reference integration.

    python -m unittest -v test_browserbase_integration

These tests run without Browserbase credentials, without a Browserbase account,
and without network access. They assert that the evidence is honestly labelled
synthetic, that the adapter reuses NTI receipt generation, that the independent
receiver reaches the pinned verdicts, and that missing evidence never passes.
"""
from __future__ import annotations

import ast
import copy
import hashlib
import json
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from nti_conformance.canonical import canonical_bytes, sha256_hex

import browserbase_contract as contract
import make_receiver_policy
import nti_adapter
import produce
import receiver
import synthetic_producer
from nti_domain import receipts, transport

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
CASES = json.loads((HERE / "cases.json").read_text(encoding="utf-8"))
EXPECTED_CASES = {
    "valid",
    "modified-evidence",
    "missing-evidence",
    "invalid-signature",
    "identity-mismatch",
    "delegation-mismatch",
    "expired-authority",
    "revoked-authority",
}


def run_cli(*args: str, cwd: Path = HERE) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, *args], cwd=cwd, capture_output=True, text=True, timeout=600
    )


def case_report(name: str) -> dict:
    path = HERE / "run" / "cases" / name / "receiver" / "report.json"
    if not path.is_file():
        raise AssertionError(f"demo has not written {path}")
    return json.loads(path.read_text(encoding="utf-8"))


class SyntheticProducerTests(unittest.TestCase):
    def test_evidence_is_deterministic_and_matches_frozen_fixture(self) -> None:
        first = synthetic_producer.evidence_document()
        second = synthetic_producer.evidence_document()
        self.assertEqual(first, second)
        fixture = json.loads((HERE / "fixtures" / "synthetic-evidence.json").read_text(encoding="utf-8"))
        self.assertEqual(first, fixture)
        manifest = (HERE / "fixtures" / "MANIFEST.sha256").read_text(encoding="utf-8").strip().split()
        self.assertEqual(len(manifest), 2)
        digest, name = manifest
        self.assertEqual(name, "synthetic-evidence.json")
        actual = hashlib.sha256((HERE / "fixtures" / name).read_bytes()).hexdigest()
        self.assertEqual(actual, digest)

    def test_every_generated_item_is_explicitly_synthetic(self) -> None:
        document = synthetic_producer.evidence_document()
        provenance = document["provenance"]
        self.assertIs(document["synthetic"], True)
        self.assertEqual(provenance["data_origin"], "synthetic")
        self.assertIs(provenance["synthetic"], True)
        self.assertEqual(provenance["provider"], "none")
        self.assertIs(provenance["browserbase_session"], False)
        self.assertIn("not produced by browserbase", provenance["provider_statement"].lower())
        self.assertIn("synthetic", document["evidence_id"])
        self.assertIn("synthetic", document["session"]["session_id"])
        for name in ("session", "task", "content", "metadata"):
            self.assertIs(document[name]["synthetic"], True, name)
        self.assertGreater(len(document["events"]), 0)
        for event in document["events"]:
            self.assertIs(event["synthetic"], True, event)
            self.assertEqual(event["source"], "synthetic")
        content_digest = sha256_hex(canonical_bytes(document["content"]))
        events_digest = sha256_hex(canonical_bytes(document["events"]))
        self.assertEqual(document["digests"]["content_sha256"], content_digest)
        self.assertEqual(document["digests"]["events_sha256"], events_digest)

    def test_standalone_producer_writes_only_labelled_fixtures(self) -> None:
        out = Path(tempfile.mkdtemp())
        completed = run_cli("synthetic_producer.py", "--out", str(out))
        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
        self.assertIn("not produced by Browserbase", completed.stdout)
        evidence = json.loads((out / "evidence.json").read_text(encoding="utf-8"))
        identity = json.loads((out / "identity.json").read_text(encoding="utf-8"))
        delegation = json.loads((out / "delegation.unsigned.json").read_text(encoding="utf-8"))
        self.assertEqual(evidence, synthetic_producer.evidence_document())
        self.assertIs(identity["synthetic"], True)
        self.assertEqual(identity["data_origin"], "synthetic")
        self.assertEqual(delegation["schema"], "nti.delegation/1")
        self.assertNotIn("signature", delegation)
        self.assertEqual(
            delegation["expected_effect_digest"],
            receipts.digest_of_effect(delegation["expected_effect"]),
        )


class AdapterTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.tmp = Path(tempfile.mkdtemp())
        cls.produced = produce.produce_case(cls.tmp / "producer", case_name="adapter-test")
        cls.evidence = cls.produced["evidence"]
        cls.identity = json.loads(
            (cls.produced["case_dir"] / "identity.json").read_text(encoding="utf-8")
        )
        cls.delegation = cls.produced["delegation"]

    def rebuild(self, **overrides) -> dict:
        arguments = {
            "evidence": self.evidence,
            "identity": self.identity,
            "delegation": self.delegation,
            "signing_key": self.produced["runner_key"],
            "receipt_id": "rcpt-adapter-unit",
            "issued_at": synthetic_producer.ISSUED_AT,
            "recorded_at": synthetic_producer.RECORDED_AT,
        }
        arguments.update(overrides)
        return nti_adapter.build_receipt(**arguments)

    def test_adapter_recomputes_declared_digests(self) -> None:
        digests = nti_adapter.validate_evidence(self.evidence)
        self.assertEqual(digests.content_sha256, self.evidence["digests"]["content_sha256"])
        self.assertEqual(digests.events_sha256, self.evidence["digests"]["events_sha256"])
        self.assertEqual(
            digests.evidence_sha256,
            self.produced["receipt"]["observed_status"]["response_digest"],
        )

    def test_adapter_rejects_tampering_and_mislabeling(self) -> None:
        tampered = copy.deepcopy(self.evidence)
        tampered["content"]["text"] += " tampered"
        with self.assertRaises(nti_adapter.EvidenceError):
            nti_adapter.validate_evidence(tampered)

        claimed = copy.deepcopy(self.evidence)
        claimed["provenance"]["provider"] = "browserbase"
        with self.assertRaises(nti_adapter.EvidenceError):
            nti_adapter.validate_evidence(claimed)

        relabelled = copy.deepcopy(self.evidence)
        relabelled["provenance"]["data_origin"] = "browserbase"
        relabelled["provenance"]["provider"] = "browserbase"
        with self.assertRaises(nti_adapter.EvidenceError):
            nti_adapter.validate_evidence(relabelled)

    def test_adapter_rejects_identity_or_delegation_mismatch(self) -> None:
        wrong_identity = synthetic_producer.identity_document(
            actor=synthetic_producer.OTHER_AGENT_ACTOR
        )
        with self.assertRaises(nti_adapter.EvidenceError):
            self.rebuild(identity=wrong_identity)

        wrong_effect = dict(synthetic_producer.TASK_EFFECT, units=2)
        wrong_delegation = synthetic_producer.delegation_document(effect=wrong_effect)
        wrong_delegation = dict(
            wrong_delegation,
            expected_effect_digest=receipts.digest_of_effect(wrong_effect),
        )
        with self.assertRaises(nti_adapter.EvidenceError):
            self.rebuild(delegation=wrong_delegation)

    def test_adapter_uses_existing_receipt_builder_and_preserves_provenance(self) -> None:
        with mock.patch("nti_adapter.receipts.build", wraps=receipts.build) as builder:
            receipt = self.rebuild()
        self.assertEqual(builder.call_count, 1)
        self.assertEqual(receipt["schema"], "nti.receipt.pq/4")
        self.assertEqual(receipt["signature"]["alg"], "ML-DSA-87")
        self.assertEqual(len(receipt["merkle_root"]), 64)
        self.assertTrue(receipt["signing_key_id"].startswith("sha256:"))
        self.assertEqual(receipt["action"]["actor"], synthetic_producer.AGENT_ACTOR)
        self.assertEqual(receipt["action"]["signer_id"], synthetic_producer.ORG)
        self.assertEqual(receipt["action"]["capability_id"], synthetic_producer.CAPABILITY_ID)
        self.assertEqual(receipt["action"]["capability_token_ref"], synthetic_producer.DELEGATION_ID)
        self.assertEqual(
            receipt["observed_status"]["response_digest"],
            receipts.digest_of_effect(self.evidence),
        )
        diagnostics = receipt["diagnostics"]["evidence"]
        self.assertEqual(diagnostics["provenance"], self.evidence["provenance"])
        self.assertEqual(diagnostics["provenance"]["data_origin"], "synthetic")
        self.assertEqual(diagnostics["digests"]["content_sha256"], self.evidence["digests"]["content_sha256"])
        self.assertIn("does not prove", receipt["diagnostics"]["authenticity"]["statement"])

        # Existing independent verifier accepts the receipt bytes.
        work = Path(tempfile.mkdtemp())
        receipt_path = work / "receipt.json"
        receipt_path.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        key_path = work / "signer.pub"
        key_path.write_text(self.produced["runner_key"].public_key_hex() + "\n", encoding="utf-8")
        completed = run_cli(
            "-m",
            "nti_conformance.cli",
            "--receipt",
            str(receipt_path),
            "--public-key",
            str(key_path),
            "--json",
        )
        payload = json.loads(completed.stdout)
        self.assertEqual(completed.returncode, 0, payload)
        self.assertEqual(payload["final_verdict"], "PASS")
        self.assertEqual(payload["integrity_verdict"], "PASS")
        self.assertEqual(payload["authority_verdict"], "PASS")


class ReceiverTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        completed = run_cli("demo.py")
        if completed.returncode != 0:
            raise AssertionError(completed.stdout + completed.stderr)
        cls.demo_stdout = completed.stdout

    def test_demo_reports_all_cases_as_expected(self) -> None:
        self.assertIn("all cases behaved as expected", self.demo_stdout)
        self.assertNotIn("MISMATCH", self.demo_stdout)

    def test_all_cases_match_the_pinned_table(self) -> None:
        self.assertEqual(set(CASES) - {"_comment"}, EXPECTED_CASES)
        for name in sorted(EXPECTED_CASES):
            expected = CASES[name]
            with self.subTest(case=name):
                report = case_report(name)
                self.assertEqual(report["final_verdict"], expected["final_verdict"])
                self.assertEqual(report["exit_code"], expected["exit"])
                self.assertEqual(report["reliance"]["decision"], expected["reliance"])
                layer = expected.get("must_fail_layer")
                if layer:
                    self.assertEqual(report["layers"][layer]["verdict"], expected["final_verdict"])

    def test_valid_case_separates_synthetic_asserted_and_independently_verified(self) -> None:
        report = case_report("valid")
        self.assertEqual(report["final_verdict"], "PASS")
        self.assertEqual(report["reliance"]["decision"], "ACCEPT_EVIDENCE_ONLY")
        self.assertEqual(report["reliance"]["source_authenticity"], "not_established")
        self.assertTrue(
            any("Browserbase" in item for item in report["reliance"]["what_a_pass_does_not_establish"])
        )
        basis = report["evidence_basis"]
        self.assertIs(basis["synthetic"]["declared"], True)
        self.assertEqual(basis["synthetic"]["data_origin"], "synthetic")
        self.assertEqual(basis["synthetic"]["provider"], "none")
        self.assertGreaterEqual(len(basis["asserted"]), 2)
        verified = {item["check"] for item in basis["independently_verified"]}
        self.assertTrue(
            {"issuer_trust", "integrity", "authorization", "delegation", "evidence"} <= verified
        )
        for layer in report["layers"].values():
            self.assertEqual(layer["verdict"], "PASS")
        self.assertIn("digest", report["provenance_note"])
        self.assertIn("does not prove", report["provenance_note"])

    def test_missing_evidence_is_inconclusive_never_pass(self) -> None:
        report = case_report("missing-evidence")
        self.assertEqual(report["final_verdict"], "INCONCLUSIVE")
        self.assertNotEqual(report["final_verdict"], "PASS")
        self.assertEqual(report["reliance"]["decision"], "HOLD")
        self.assertEqual(report["layers"]["evidence"]["verdict"], "INCONCLUSIVE")
        self.assertIn("evidence_missing", report["layers"]["evidence"]["reasons"][0])
        self.assertEqual(report["layers"]["integrity"]["verdict"], "PASS")
        self.assertIn("NOT_EVALUABLE", report["reasons"])

    def test_modified_evidence_fails_even_after_declared_digest_is_updated(self) -> None:
        report = case_report("modified-evidence")
        self.assertEqual(report["final_verdict"], "FAIL")
        self.assertEqual(report["reliance"]["decision"], "REFUSE")
        self.assertEqual(report["layers"]["evidence"]["verdict"], "FAIL")
        self.assertIn("evidence_modified", report["layers"]["evidence"]["reasons"][0])
        self.assertEqual(report["layers"]["integrity"]["verdict"], "PASS")
        self.assertEqual(report["layers"]["identity"]["verdict"], "PASS")

    def test_invalid_signature_fails_integrity(self) -> None:
        report = case_report("invalid-signature")
        self.assertEqual(report["final_verdict"], "FAIL")
        self.assertEqual(report["layers"]["integrity"]["verdict"], "FAIL")
        self.assertIn("signature does not verify", report["layers"]["integrity"]["reasons"][0])

    def test_identity_mismatch_is_specific_and_other_layers_pass(self) -> None:
        report = case_report("identity-mismatch")
        self.assertEqual(report["final_verdict"], "FAIL")
        self.assertEqual(report["layers"]["identity"]["verdict"], "FAIL")
        self.assertIn("identity_mismatch", report["layers"]["identity"]["reasons"][0])
        self.assertIn("other-runner", report["layers"]["identity"]["reasons"][0])
        for layer in ("issuer_trust", "integrity", "delegation", "delegation_signature",
                      "authorization", "evidence", "replay"):
            self.assertEqual(report["layers"][layer]["verdict"], "PASS", layer)

    def test_delegation_mismatch_is_specific_and_receipt_is_intact(self) -> None:
        report = case_report("delegation-mismatch")
        self.assertEqual(report["final_verdict"], "FAIL")
        self.assertEqual(report["layers"]["delegation"]["verdict"], "FAIL")
        self.assertIn("delegation", report["layers"]["delegation"]["reasons"][0])
        self.assertEqual(report["layers"]["integrity"]["verdict"], "PASS")
        self.assertEqual(report["layers"]["identity"]["verdict"], "PASS")

    def test_expired_and_revoked_authority_fail(self) -> None:
        expired = case_report("expired-authority")
        self.assertEqual(expired["final_verdict"], "FAIL")
        self.assertEqual(expired["layers"]["delegation_scope"]["verdict"], "FAIL")
        self.assertIn("delegation_expired", expired["layers"]["delegation_scope"]["reasons"][0])
        self.assertEqual(expired["layers"]["authorization"]["verdict"], "FAIL")

        revoked = case_report("revoked-authority")
        self.assertEqual(revoked["final_verdict"], "FAIL")
        self.assertEqual(revoked["layers"]["authority_revocation"]["verdict"], "FAIL")
        self.assertIn("authority_revoked", revoked["layers"]["authority_revocation"]["reasons"][0])
        self.assertEqual(revoked["layers"]["delegation"]["verdict"], "PASS")
        self.assertEqual(revoked["layers"]["authorization"]["verdict"], "PASS")

    def test_receiver_does_not_import_or_read_producer_code(self) -> None:
        source = (HERE / "receiver.py").read_text(encoding="utf-8")
        tree = ast.parse(source)
        roots = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                roots.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                roots.add(node.module.split(".")[0])
        forbidden = {"nti_adapter", "synthetic_producer", "produce", "make_receiver_policy", "common"}
        self.assertFalse(roots & forbidden, roots & forbidden)

        inbox = Path(tempfile.mkdtemp())
        valid_dir = HERE / "run" / "cases" / "valid"
        shutil.copy(valid_dir / "producer" / "bundle.json", inbox / "bundle.json")
        shutil.copy(valid_dir / "receiver" / "policy.json", inbox / "policy.json")
        completed = run_cli(
            str(HERE / "receiver.py"),
            "--bundle",
            str(inbox / "bundle.json"),
            "--policy",
            str(inbox / "policy.json"),
            "--replay-state",
            str(inbox / "replay.json"),
            "--now-ms",
            str(synthetic_producer.NOW_MS),
            "--json",
            cwd=inbox,
        )
        payload = json.loads(completed.stdout)
        self.assertEqual(completed.returncode, 0, payload)
        self.assertEqual(payload["final_verdict"], "PASS")

    def test_unrebuilt_edited_bundle_is_not_adjudicated_as_pass(self) -> None:
        work = Path(tempfile.mkdtemp())
        valid_dir = HERE / "run" / "cases" / "valid"
        bundle = transport.read(valid_dir / "producer" / "bundle.json")
        receipt = copy.deepcopy(bundle.receipt)
        receipt["decision"] = "Deny"
        document = bundle.as_dict()
        document["receipt"] = receipt
        (work / "bundle.json").write_text(json.dumps(document), encoding="utf-8")
        completed = run_cli(
            "receiver.py",
            "--bundle",
            str(work / "bundle.json"),
            "--policy",
            str(valid_dir / "receiver" / "policy.json"),
            "--replay-state",
            str(work / "replay.json"),
            "--now-ms",
            str(synthetic_producer.NOW_MS),
            "--json",
        )
        self.assertNotEqual(completed.returncode, 0)
        self.assertEqual(completed.returncode, 65)
        self.assertIn("not adjudicated", completed.stderr)

    def test_rejection_is_sticky_on_replay(self) -> None:
        work = Path(tempfile.mkdtemp())
        valid_dir = HERE / "run" / "cases" / "valid"
        command = [
            "receiver.py",
            "--bundle", str(valid_dir / "producer" / "bundle.json"),
            "--policy", str(valid_dir / "receiver" / "policy.json"),
            "--replay-state", str(work / "replay.json"),
            "--now-ms", str(synthetic_producer.NOW_MS),
            "--json",
        ]
        first = run_cli(*command)
        second = run_cli(*command)
        self.assertEqual(first.returncode, 0)
        self.assertEqual(second.returncode, 1)
        payload = json.loads(second.stdout)
        self.assertEqual(payload["final_verdict"], "FAIL")
        self.assertEqual(payload["layers"]["replay"]["verdict"], "FAIL")

    def test_typescript_verifier_agrees_when_installed(self) -> None:
        ts_dir = REPO / "packages" / "nti-verify-ts"
        if not (ts_dir / "node_modules").exists():
            self.skipTest("packages/nti-verify-ts/node_modules is not installed")
        valid_dir = HERE / "run" / "cases" / "valid" / "producer"
        completed = subprocess.run(
            [
                "node",
                "src/cli.ts",
                str(valid_dir / "receipt.json"),
                "--key",
                str(valid_dir / "published-keys" / "receipt-signer.pub"),
                "--json",
            ],
            cwd=ts_dir,
            capture_output=True,
            text=True,
            timeout=300,
        )
        payload = json.loads(completed.stdout)
        verdict = payload.get("final_verdict") or payload.get("verdict")
        self.assertEqual(completed.returncode, 0, payload)
        self.assertEqual(verdict, "PASS")
        self.assertEqual(payload.get("integrity_verdict") or payload.get("integrity"), "PASS")


class ContractTests(unittest.TestCase):
    def request(self) -> contract.BrowserbaseEvidenceRequest:
        return contract.BrowserbaseEvidenceRequest(
            session_id="synthetic-session-0001",
            task_id=synthetic_producer.TASK_ID,
            operation=synthetic_producer.OPERATION,
            capability_id=synthetic_producer.CAPABILITY_ID,
            url=synthetic_producer.URL,
            effect=dict(synthetic_producer.TASK_EFFECT),
            agent_identity=synthetic_producer.AGENT_ACTOR,
            delegation_id=synthetic_producer.DELEGATION_ID,
        )

    def test_live_adapter_refuses_without_credentials(self) -> None:
        adapter = contract.UnavailableBrowserbaseAdapter()
        self.assertFalse(adapter.supports("GET /v1/sessions/{id}"))
        with self.assertRaises(contract.BrowserbaseLiveAccessUnavailable) as raised:
            adapter.acquire(self.request())
        message = str(raised.exception).lower()
        self.assertIn("unavailable", message)
        self.assertIn("credentials", message)
        self.assertIn("synthetic", message)

    def test_request_requires_documented_fields(self) -> None:
        with self.assertRaises(contract.BrowserbaseInputError):
            contract.BrowserbaseEvidenceRequest(
                session_id="",
                task_id=synthetic_producer.TASK_ID,
                operation=synthetic_producer.OPERATION,
                capability_id=synthetic_producer.CAPABILITY_ID,
                url=synthetic_producer.URL,
                effect=dict(synthetic_producer.TASK_EFFECT),
                agent_identity=synthetic_producer.AGENT_ACTOR,
                delegation_id=synthetic_producer.DELEGATION_ID,
            ).validate()
        with self.assertRaises(contract.BrowserbaseInputError):
            contract.BrowserbaseEvidenceRequest(
                session_id="s",
                task_id="t",
                operation="observe_page",
                capability_id="browser:observe",
                url=synthetic_producer.URL,
                effect={"operation": "another_operation"},
                agent_identity=synthetic_producer.AGENT_ACTOR,
                delegation_id=synthetic_producer.DELEGATION_ID,
            ).validate()

    def test_confirmed_fields_and_mapping_are_declared(self) -> None:
        for field in ("id", "createdAt", "updatedAt", "projectId", "status", "startedAt",
                      "expiresAt", "region", "proxyBytes", "keepAlive"):
            self.assertIn(field, contract.REQUIRED_SESSION_METADATA_FIELDS)
        self.assertEqual(
            set(contract.SESSION_STATUSES),
            {"PENDING", "RUNNING", "ERROR", "TIMED_OUT", "COMPLETED"},
        )
        self.assertEqual(contract.CONFIRMED_API_BASE, "https://api.browserbase.com")
        self.assertEqual(contract.CONFIRMED_AUTH_HEADER, "X-BB-API-Key")
        mapping = contract.NTI_FIELD_MAPPING
        for key in ("evidence.task.effect", "identity.actor", "delegation.delegation_id",
                    "evidence (whole normalized bundle)"):
            self.assertIn(key, mapping)
        self.assertIn("evidence.task.effect", mapping)
        self.assertIn("action.payload_hash", mapping["evidence.task.effect"])
        self.assertIn("observed_status.response_digest", mapping["evidence (whole normalized bundle)"])
        self.assertTrue(any("live Browserbase API calls" in item for item in contract.UNSUPPORTED_CAPABILITIES))
        self.assertTrue(any("GET /v1/sessions/{id}" in item for item in contract.PROPOSED_CAPABILITIES_AFTER_ACCESS))

    def test_browserbase_validator_refuses_synthetic_evidence(self) -> None:
        with self.assertRaises(contract.BrowserbaseInputError):
            contract.validate_browserbase_evidence(synthetic_producer.evidence_document())


class HygieneTests(unittest.TestCase):
    def committed_files(self) -> list[Path]:
        files = []
        for path in HERE.rglob("*"):
            if not path.is_file():
                continue
            if any(part in {"run", "__pycache__", ".git"} for part in path.parts):
                continue
            if path.suffix in {".pyc"}:
                continue
            files.append(path)
        return files

    def test_no_committed_private_keys_or_secret_values(self) -> None:
        patterns = [
            re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
            re.compile(r"\"private_key\"\s*:\s*\"[A-Za-z0-9+/=]{32,}"),
            re.compile(r"(?i)(?:api[_-]?key|secret|token)\s*=\s*[\"'][A-Za-z0-9_\-]{12,}[\"']"),
            re.compile(r"(?i)x-bb-api-key\s*:\s*[A-Za-z0-9_\-]{8,}"),
        ]
        for path in self.committed_files():
            text = path.read_text(encoding="utf-8", errors="ignore")
            for pattern in patterns:
                self.assertIsNone(pattern.search(text), f"secret-shaped text in {path}")
        self.assertFalse(any(path.name.endswith(".json") and "keys" in path.parts
                             for path in self.committed_files()))
        self.assertIn("run/", (HERE / ".gitignore").read_text(encoding="utf-8"))

    def test_required_documentation_exists_and_states_the_boundary(self) -> None:
        required = [
            "README.md",
            "INTRODUCTION.md",
            "QUICKSTART.md",
            "ARCHITECTURE.md",
            "EVIDENCE-MAPPING.md",
            "LIMITATIONS.md",
        ]
        for name in required:
            path = HERE / name
            self.assertTrue(path.is_file(), name)
            self.assertGreater(len(path.read_text(encoding="utf-8")), 500, name)
        architecture = (HERE / "ARCHITECTURE.md").read_text(encoding="utf-8")
        self.assertIn("```mermaid", architecture)
        quickstart = (HERE / "QUICKSTART.md").read_text(encoding="utf-8")
        for command in ("synthetic_producer.py", "produce.py", "make_receiver_policy.py",
                        "receiver.py", "demo.py", "test_browserbase_integration"):
            self.assertIn(command, quickstart)
        limitations = (HERE / "LIMITATIONS.md").read_text(encoding="utf-8")
        self.assertIn("synthetic", limitations.lower())
        self.assertIn("not produced by browserbase", limitations.lower())
        readme = (HERE / "README.md").read_text(encoding="utf-8")
        self.assertIn("not produced by Browserbase", readme)
        self.assertIn("does not prove", readme)
        mapping = (HERE / "EVIDENCE-MAPPING.md").read_text(encoding="utf-8")
        for url in ("https://docs.browserbase.com/reference/api/get-a-session",
                    "https://docs.browserbase.com/reference/api/session-logs",
                    "https://docs.browserbase.com/platform/browser/core-features/session-metadata"):
            self.assertIn(url, mapping)
        for term in ("Implemented", "Tested", "Synthetic", "Proposed", "Not yet validated"):
            self.assertIn(term, readme + "\n" + architecture + "\n" + limitations)


if __name__ == "__main__":
    unittest.main()
