"""The evaluation package's claims, checked.

These tests keep the documentation honest: the bundle verifies, tampering fails,
a signed-but-unadjudicable receipt stays INCONCLUSIVE, a regenerated bundle
verifies under its own key, and no page in this directory asserts that Firecrawl
adopted anything or that NTI is certified.
"""
from __future__ import annotations

import hashlib
import json
import re
import shutil
from pathlib import Path

import pytest

import verify_bundle

HERE = Path(__file__).resolve().parent
BUNDLE = HERE / "sample-bundle"

BANNED = [
    r"firecrawl\s+(?:has\s+|have\s+)?(?:adopted|integrated|endorsed|approved)",
    r"production[- ]ready",
    r"certified",
    r"\biso[- ]?\d+",
    r"\bcen\b",
]
NEGATION = re.compile(r"\b(?:not|no|never|none|neither|cannot)\b|n't", re.IGNORECASE)


def copy_bundle(destination: Path) -> Path:
    target = destination / "bundle"
    shutil.copytree(BUNDLE, target)
    return target


def rehash_manifest(bundle: Path) -> None:
    manifest = json.loads((bundle / "manifest.json").read_text())
    for entry in manifest["files"]:
        entry["sha256"] = hashlib.sha256((bundle / entry["path"]).read_bytes()).hexdigest()
    (bundle / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")


def test_committed_bundle_verifies_pass():
    verdict, result = verify_bundle.run(BUNDLE, include_variant=True)
    assert verdict == "PASS", result
    assert result["exit_code"] == 0
    assert result["files"]["verdict"] == "PASS"
    assert [row["receipt"] for row in result["receipts"]] == ["PASS", "PASS"]


def test_bundle_declares_itself_synthetic():
    manifest = json.loads((BUNDLE / "manifest.json").read_text())
    assert manifest["data_origin"] == "synthetic"
    assert "not firecrawl output" in manifest["what_this_is_not"].lower()
    assert manifest["signer"]["signer_id"] == "org:nti-evaluation"
    assert len(manifest["receipts"]) == 2
    assert len(manifest["failed_pages"]) == 1


def test_tampered_response_fails(tmp_path):
    bundle = copy_bundle(tmp_path)
    page = bundle / "pages" / "page-2.json"
    page.write_text(page.read_text().replace("retry_limit", "retry_limit_x"))

    verdict, result = verify_bundle.run(bundle, include_variant=False)
    assert verdict == "FAIL"
    assert result["exit_code"] == 1
    assert result["files"]["verdict"] == "FAIL"
    assert any(row["file"] == "FAIL" for row in result["receipts"])


def test_tampered_receipt_fails_even_when_the_manifest_is_rehashed(tmp_path):
    bundle = copy_bundle(tmp_path)
    receipt = bundle / "receipts" / "scr_eval_0001_install.json"
    body = json.loads(receipt.read_text())
    body["action"]["capability_id"] = "eval:scrape-all"
    receipt.write_text(json.dumps(body, indent=2, sort_keys=True) + "\n")
    rehash_manifest(bundle)

    verdict, result = verify_bundle.run(bundle, include_variant=False)
    assert result["files"]["verdict"] == "PASS", "the manifest was rehashed, so the index check passes"
    assert verdict == "FAIL"
    row = next(row for row in result["receipts"] if row["scrape_id"] == "scr_eval_0001_install")
    assert row["receipt"] == "FAIL"
    assert row["integrity"] == "FAIL"
    assert row["exit_code"] == 1


def test_signed_without_provenance_is_inconclusive_not_pass():
    verdict, result = verify_bundle.run(BUNDLE, include_variant=True)
    variant = result["variant"]
    assert variant is not None
    assert variant["receipt"] == "INCONCLUSIVE"
    assert variant["integrity"] == "PASS", "the signature is valid; only the authority layer refuses"
    assert variant["authority"] == "INCONCLUSIVE"
    assert variant["exit_code"] == 2
    assert verdict == "PASS", "the negative control must not drag the bundle verdict down"


def test_regenerated_bundle_verifies_under_its_own_key(tmp_path):
    pytest.importorskip("ube_foundation")
    import make_bundle

    out = tmp_path / "fresh"
    make_bundle.generate(out)
    verdict, result = verify_bundle.run(out, include_variant=True)
    assert verdict == "PASS", result
    fresh = json.loads((out / "manifest.json").read_text())
    committed = json.loads((BUNDLE / "manifest.json").read_text())
    assert fresh["signer"]["signing_key_id"] != committed["signer"]["signing_key_id"]


def test_docs_do_not_overclaim():
    """Every mention of adoption, certification or a standards body must sit in a
    sentence that denies it. Cheap, crude, and it fails on a careless rewrite."""
    offenders = []
    for path in sorted(HERE.glob("*.md")):
        for sentence in re.split(r"(?<=[.!?])\s+", path.read_text().replace("\n", " ")):
            if NEGATION.search(sentence):
                continue
            for pattern in BANNED:
                if re.search(pattern, sentence, re.IGNORECASE):
                    offenders.append(f"{path.name}: {sentence.strip()[:120]}")
    assert not offenders, "unqualified claim:\n" + "\n".join(offenders)


def test_readme_states_the_boundary():
    text = (HERE / "README.md").read_text().lower()
    assert "has not adopted" in text
    assert "not firecrawl output" in text or "it did not" in text
    assert "synthetic" in text
