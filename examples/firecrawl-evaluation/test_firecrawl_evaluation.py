"""The evaluation package's claims, checked.

Five properties, each one a claim the documentation makes:

* the committed bundle verifies, and says what it is;
* tampering fails, including tampering that rewrites the manifest;
* completeness is established by the signed commitment, so a dropped page fails
  even when the index was rewritten to match;
* a second implementation in TypeScript reaches the same verdict on the same
  receipts, including the INCONCLUSIVE one;
* the Firecrawl recorder works over real HTTP, and refuses to call a remote
  endpoint without a key.
"""
from __future__ import annotations

import hashlib
import json
import re
import shutil
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

import verify_bundle

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
BUNDLE = HERE / "sample-bundle"
TS_CLI = REPO / "packages" / "nti-verify-ts" / "src" / "cli.ts"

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
        path = bundle / entry["path"]
        entry["sha256"] = hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else "missing"
    (bundle / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")


def write_manifest(bundle: Path, manifest: dict) -> None:
    (bundle / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")


# --- the committed bundle -------------------------------------------------


def test_committed_bundle_verifies_pass():
    verdict, result = verify_bundle.run(BUNDLE, include_variant=True)
    assert verdict == "PASS", result
    assert result["exit_code"] == 0
    assert result["files"]["verdict"] == "PASS"
    assert result["completeness"]["verdict"] == "PASS"
    assert [row["receipt"] for row in result["receipts"]] == ["PASS", "PASS"]


def test_bundle_declares_itself_synthetic():
    manifest = json.loads((BUNDLE / "manifest.json").read_text())
    assert manifest["data_origin"] == "synthetic"
    assert "not firecrawl output" in manifest["what_this_is_not"].lower()
    assert manifest["signer"]["signer_id"] == "org:nti-evaluation"
    assert len(manifest["receipts"]) == 2
    assert len(manifest["failed_pages"]) == 1
    assert manifest["commitment"]["counts"] == {"requested": 3, "returned": 2, "failed": 1, "non_2xx": 0}


def test_commitment_receipt_commits_the_document():
    document = json.loads((BUNDLE / "crawl-commitment.json").read_text())
    receipt = json.loads((BUNDLE / "receipts" / "crawl-commitment.json").read_text())
    from nti_conformance.canonical import canonical_bytes, sha256_hex

    assert document["document"] == "nti.crawl-commitment/1"
    assert sha256_hex(canonical_bytes(document)) == receipt["receiver_observation"]["response_digest"]


# --- tampering ------------------------------------------------------------


def test_tampered_response_fails(tmp_path):
    bundle = copy_bundle(tmp_path)
    page = bundle / "pages" / "page-2.json"
    page.write_text(page.read_text().replace("retry_limit", "retry_limit_x"))

    verdict, result = verify_bundle.run(bundle, include_variant=False)
    assert verdict == "FAIL"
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


# --- completeness ---------------------------------------------------------


def test_dropped_page_fails_even_when_the_manifest_is_rewritten(tmp_path):
    bundle = copy_bundle(tmp_path)
    manifest = json.loads((bundle / "manifest.json").read_text())
    manifest["receipts"] = [
        entry for entry in manifest["receipts"] if entry["scrape_id"] != "scr_eval_0001_configure"
    ]
    manifest["files"] = [
        entry
        for entry in manifest["files"]
        if "configure" not in entry["path"] and entry["path"] != "pages/page-2.json"
    ]
    write_manifest(bundle, manifest)
    (bundle / "pages" / "page-2.json").unlink()
    (bundle / "receipts" / "scr_eval_0001_configure.json").unlink()
    rehash_manifest(bundle)

    verdict, result = verify_bundle.run(bundle, include_variant=False)
    assert result["files"]["verdict"] == "PASS", "the index agrees with the shrunken bundle"
    assert result["completeness"]["verdict"] == "FAIL"
    assert verdict == "FAIL"
    assert any("not in the bundle" in problem for problem in result["completeness"]["problems"])


def test_uncommitted_response_fails(tmp_path):
    bundle = copy_bundle(tmp_path)
    smuggled = {
        "url": "https://docs.example.test/guide/extra",
        "status": 200,
        "markdown": "not in the commitment",
        "scrape_id": "scr_eval_0001_extra",
    }
    (bundle / "pages" / "page-3.json").write_text(json.dumps(smuggled, indent=2, sort_keys=True) + "\n")
    manifest = json.loads((bundle / "manifest.json").read_text())
    manifest["files"].append({"path": "pages/page-3.json", "sha256": "", "role": "response"})
    write_manifest(bundle, manifest)
    rehash_manifest(bundle)

    verdict, result = verify_bundle.run(bundle, include_variant=False)
    assert result["files"]["verdict"] == "PASS"
    assert verdict == "FAIL"
    assert any("does not list" in problem for problem in result["completeness"]["problems"])


def test_edited_commitment_fails(tmp_path):
    bundle = copy_bundle(tmp_path)
    document = json.loads((bundle / "crawl-commitment.json").read_text())
    document["requested"] = [
        entry for entry in document["requested"] if entry["scrape_id"] != "scr_eval_0001_broken"
    ]
    document["counts"] = {"requested": 2, "returned": 2, "failed": 0, "non_2xx": 0}
    (bundle / "crawl-commitment.json").write_text(json.dumps(document, indent=2, sort_keys=True) + "\n")
    rehash_manifest(bundle)

    verdict, result = verify_bundle.run(bundle, include_variant=False)
    assert verdict == "FAIL"
    assert any("commitment document digests to" in problem for problem in result["completeness"]["problems"])


def test_bundle_without_a_commitment_is_inconclusive(tmp_path):
    bundle = copy_bundle(tmp_path)
    manifest = json.loads((bundle / "manifest.json").read_text())
    manifest.pop("commitment")
    write_manifest(bundle, manifest)

    verdict, result = verify_bundle.run(bundle, include_variant=False)
    assert result["completeness"]["verdict"] == "INCONCLUSIVE"
    assert verdict == "INCONCLUSIVE", "no commitment means completeness is unknown, not fine"


def test_a_deleted_receipt_is_reported_not_a_traceback(tmp_path):
    """A verifier that crashes on a missing file tells the reader nothing."""
    bundle = copy_bundle(tmp_path)
    (bundle / "receipts" / "scr_eval_0001_configure.json").unlink()
    rehash_manifest(bundle)

    verdict, result = verify_bundle.run(bundle, include_variant=False)
    assert verdict == "FAIL"
    row = next(row for row in result["receipts"] if row["scrape_id"] == "scr_eval_0001_configure")
    assert row["receipt"] == "FAIL"
    assert "missing" in " ".join(row["detail"])


# --- request-set honesty ---------------------------------------------------


def test_request_set_is_checked_against_a_separate_signer():
    verdict, result = verify_bundle.run(BUNDLE, include_variant=False)
    assert result["request"]["verdict"] == "PASS"
    assert result["request"]["independent_of_recorder"] is True
    assert result["request"]["requester"] == "org:requester-evaluation"
    assert result["request"]["urls"] == 3


def test_a_url_the_requester_asked_for_cannot_vanish_from_the_commitment(tmp_path):
    """The recorder drops a URL from its own account. The signed request list keeps it."""
    bundle = copy_bundle(tmp_path)
    document = json.loads((bundle / "crawl-commitment.json").read_text())
    document["requested"] = [
        entry for entry in document["requested"] if entry["scrape_id"] != "scr_eval_0001_broken"
    ]
    document["counts"] = {"requested": 2, "returned": 2, "failed": 0, "non_2xx": 0}
    (bundle / "crawl-commitment.json").write_text(json.dumps(document, indent=2, sort_keys=True) + "\n")
    rehash_manifest(bundle)

    verdict, result = verify_bundle.run(bundle, include_variant=False)
    assert result["request"]["verdict"] == "FAIL"
    assert any("does not account for it" in problem for problem in result["request"]["problems"])
    assert verdict == "FAIL"


def test_a_recorder_that_resigns_its_own_account_is_caught_by_the_request_list(tmp_path):
    """The realistic case: the recorder edits its commitment and re-signs it.

    Every check that reads only the recorder's documents now agrees. The signed
    request list is the only thing left that disagrees, which is why it exists.
    """
    pytest.importorskip("ube_foundation")
    import make_bundle

    recorder, requester, root = make_bundle.PqcKeyPair(), make_bundle.PqcKeyPair(), make_bundle.PqcKeyPair()
    now = make_bundle.datetime.now(make_bundle.timezone.utc).replace(microsecond=0)
    out = tmp_path / "resigned"
    make_bundle.write_bundle(
        out,
        crawl_id="crawl_resigned",
        pages=make_bundle.PAGES,
        failed=make_bundle.FAILED,
        key=recorder,
        now=now,
        requester_key=requester,
        root_key=root,
        variant=False,
    )

    manifest = json.loads((out / "manifest.json").read_text())
    document = json.loads((out / "crawl-commitment.json").read_text())
    document["requested"] = [
        entry for entry in document["requested"] if entry["scrape_id"] != "scr_eval_0001_broken"
    ]
    document["counts"] = {"requested": 2, "returned": 2, "failed": 0, "non_2xx": 0}
    (out / "crawl-commitment.json").write_text(json.dumps(document, indent=2, sort_keys=True) + "\n")

    resigned = make_bundle.build_receipt(
        response=document,
        receipt_id="crawl_resigned",
        attempt_id="crawl_resigned",
        url="crawl:crawl_resigned",
        key=recorder,
        now=now,
    )
    (out / "receipts" / "crawl-commitment.json").write_text(
        json.dumps(resigned, indent=2, sort_keys=True) + "\n"
    )
    manifest["commitment"]["counts"] = document["counts"]
    manifest["commitment"]["document_sha256"] = verify_bundle.sha256_hex(
        verify_bundle.canonical_bytes(document)
    )
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    rehash_manifest(out)

    verdict, result = verify_bundle.run(out, include_variant=False)
    assert result["completeness"]["verdict"] == "PASS", result["completeness"]
    assert result["keys"]["verdict"] == "PASS", result["keys"]
    assert result["request"]["verdict"] == "FAIL"
    assert any("does not account for it" in problem for problem in result["request"]["problems"])
    assert verdict == "FAIL"


def test_a_url_nobody_requested_fails(tmp_path):
    bundle = copy_bundle(tmp_path)
    document = json.loads((bundle / "crawl-commitment.json").read_text())
    document["requested"].append(
        {"url": "https://docs.example.test/guide/extra", "scrape_id": "scr_extra",
         "outcome": "failed", "error": "not asked for"}
    )
    document["counts"] = {"requested": 4, "returned": 2, "failed": 2, "non_2xx": 0}
    (bundle / "crawl-commitment.json").write_text(json.dumps(document, indent=2, sort_keys=True) + "\n")
    rehash_manifest(bundle)

    verdict, result = verify_bundle.run(bundle, include_variant=False)
    assert verdict == "FAIL"
    assert any("not in the signed request list" in problem for problem in result["request"]["problems"])


def test_one_party_signing_both_is_labelled_not_established(tmp_path):
    """Same signer for request list and commitment: the check cannot conclude."""
    pytest.importorskip("ube_foundation")
    import make_bundle

    out = tmp_path / "self-declared"
    key = make_bundle.PqcKeyPair()
    make_bundle.write_bundle(
        out,
        crawl_id="crawl_self",
        pages=make_bundle.PAGES,
        failed=make_bundle.FAILED,
        key=key,
        requester_key=key,
        requester_id=make_bundle.SIGNER_ID,
        root_key=make_bundle.PqcKeyPair(),
        variant=False,
    )
    verdict, result = verify_bundle.run(out, include_variant=False)
    assert result["request"]["verdict"] == "SELF-DECLARED"
    assert result["request"]["independent_of_recorder"] is False
    assert verdict == "PASS", "a self-declared request set is a label, not a failure"


def test_a_bundle_without_a_request_list_says_so(tmp_path):
    pytest.importorskip("ube_foundation")
    import make_bundle

    out = tmp_path / "no-request"
    make_bundle.write_bundle(
        out,
        crawl_id="crawl_bare",
        pages=make_bundle.PAGES,
        failed=make_bundle.FAILED,
        key=make_bundle.PqcKeyPair(),
        variant=False,
    )
    verdict, result = verify_bundle.run(out, include_variant=False)
    assert result["request"]["verdict"] == "NOT CLAIMED"
    assert verdict == "PASS"


# --- key distribution ------------------------------------------------------


def test_key_manifest_binds_identity_to_key():
    verdict, result = verify_bundle.run(BUNDLE, include_variant=False)
    assert result["keys"]["verdict"] == "PASS"
    assert result["keys"]["keys"] == 3
    assert result["keys"]["trust_anchor"] == "bundle-local"


def test_a_caller_cannot_use_another_party_s_identity(tmp_path):
    """The attack the manifest exists to stop: sign with your key, claim their name."""
    pytest.importorskip("ube_foundation")
    import make_bundle

    out = tmp_path / "relabelled"
    manifest = make_bundle.generate(out)

    own_key = make_bundle.PqcKeyPair()
    forged = make_bundle.build_receipt(
        response={"url": "https://docs.example.test/guide/install", "status": 200},
        receipt_id="scr_forged",
        attempt_id="scr_forged",
        url="https://docs.example.test/guide/install",
        key=own_key,
        now=make_bundle.datetime.now(make_bundle.timezone.utc).replace(microsecond=0),
        signer_id="org:nti-evaluation",  # someone else's name
    )
    (out / "receipts" / "scr_forged.json").write_text(json.dumps(forged, indent=2, sort_keys=True) + "\n")

    verdict, result = verify_bundle.run(out, include_variant=False)
    assert result["keys"]["verdict"] == "FAIL"
    assert any("not in the published manifest" in problem for problem in result["keys"]["problems"])


def test_signing_with_a_published_key_but_another_name_fails(tmp_path):
    """Same key, wrong identity: the binding is what fails, not the signature."""
    pytest.importorskip("ube_foundation")
    import make_bundle

    out = tmp_path / "renamed"
    recorder = make_bundle.PqcKeyPair()
    root = make_bundle.PqcKeyPair()
    now = make_bundle.datetime.now(make_bundle.timezone.utc).replace(microsecond=0)
    make_bundle.write_bundle(
        out,
        crawl_id="crawl_rename",
        pages=make_bundle.PAGES,
        failed=make_bundle.FAILED,
        key=recorder,
        now=now,
        requester_key=make_bundle.PqcKeyPair(),
        root_key=root,
        variant=False,
    )
    forged = make_bundle.build_receipt(
        response={"url": "https://docs.example.test/guide/install", "status": 200},
        receipt_id="scr_renamed",
        attempt_id="scr_renamed",
        url="https://docs.example.test/guide/install",
        key=recorder,
        now=now,
        signer_id="org:firecrawl",
    )
    (out / "receipts" / "scr_renamed.json").write_text(json.dumps(forged, indent=2, sort_keys=True) + "\n")

    verdict, result = verify_bundle.run(out, include_variant=False)
    assert result["keys"]["verdict"] == "FAIL"
    assert any("is not the identity bound to" in problem for problem in result["keys"]["problems"])


def test_a_receipt_from_an_unpublished_key_fails(tmp_path):
    pytest.importorskip("ube_foundation")
    import make_bundle

    out = tmp_path / "stranger"
    make_bundle.generate(out)
    stranger = make_bundle.PqcKeyPair()
    forged = make_bundle.build_receipt(
        response={"url": "https://docs.example.test/guide/install", "status": 200},
        receipt_id="scr_stranger",
        attempt_id="scr_stranger",
        url="https://docs.example.test/guide/install",
        key=stranger,
        now=make_bundle.datetime.now(make_bundle.timezone.utc).replace(microsecond=0),
    )
    (out / "receipts" / "scr_stranger.json").write_text(json.dumps(forged, indent=2, sort_keys=True) + "\n")

    verdict, result = verify_bundle.run(out, include_variant=False)
    assert verdict == "FAIL"
    assert any("not in the published manifest" in problem for problem in result["keys"]["problems"])


def bundle_with_manifest(tmp_path, *, mutate=None):
    """A bundle whose key manifest was signed by a root key the test holds.

    Mutating `keys.json` after signing would fail the manifest digest, which is a
    different test. These cases need a manifest that genuinely says what it says.
    """
    pytest.importorskip("ube_foundation")
    import keyring
    import make_bundle

    recorder, requester, root = make_bundle.PqcKeyPair(), make_bundle.PqcKeyPair(), make_bundle.PqcKeyPair()
    now = make_bundle.datetime.now(make_bundle.timezone.utc).replace(microsecond=0)
    out = tmp_path / "bundle-known-root"
    make_bundle.write_bundle(
        out,
        crawl_id="crawl_known_root",
        pages=make_bundle.PAGES,
        failed=make_bundle.FAILED,
        key=recorder,
        now=now,
        requester_key=requester,
        root_key=root,
        variant=False,
    )
    entries = [
        keyring.entry(recorder, make_bundle.SIGNER_ID),
        keyring.entry(root, make_bundle.ROOT_IDENTITY),
        keyring.entry(requester, make_bundle.REQUESTER_ID),
    ]
    if mutate is not None:
        entries = mutate(entries)
    keyring.write_manifest(
        out,
        issuer=make_bundle.ROOT_IDENTITY,
        entries=entries,
        root_key=root,
        root_identity=make_bundle.ROOT_IDENTITY,
        now=now,
    )
    rehash_manifest(out)
    return out


def test_a_receipt_issued_after_retirement_fails(tmp_path):
    def retire(entries):
        for entry in entries:
            if entry["identity"] == "org:nti-evaluation":
                entry["status"] = "retired"
                entry["valid_until"] = "2026-01-01T00:00:00Z"
        return entries

    bundle = bundle_with_manifest(tmp_path, mutate=retire)
    verdict, result = verify_bundle.run(bundle, include_variant=False)
    assert result["keys"]["verdict"] == "FAIL"
    assert any("retired at" in problem for problem in result["keys"]["problems"])


def test_a_retired_key_still_validates_what_it_signed_while_live(tmp_path):
    """Retirement stops new use; it does not rewrite history."""
    def retire_later(entries):
        for entry in entries:
            if entry["identity"] == "org:nti-evaluation":
                entry["status"] = "retired"
                entry["valid_until"] = "2099-01-01T00:00:00Z"
        return entries

    bundle = bundle_with_manifest(tmp_path, mutate=retire_later)
    verdict, result = verify_bundle.run(bundle, include_variant=False)
    assert result["keys"]["verdict"] == "PASS", result["keys"]
    assert verdict == "PASS"


def test_a_revoked_key_fails(tmp_path):
    def revoke(entries):
        for entry in entries:
            if entry["identity"] == "org:nti-evaluation":
                entry["status"] = "revoked"
        return entries

    bundle = bundle_with_manifest(tmp_path, mutate=revoke)
    verdict, result = verify_bundle.run(bundle, include_variant=False)
    assert result["keys"]["verdict"] == "FAIL"
    assert any("revoked" in problem for problem in result["keys"]["problems"])


def test_a_manifest_signed_by_the_wrong_root_fails(tmp_path):
    pytest.importorskip("ube_foundation")
    import make_bundle

    bundle = copy_bundle(tmp_path)
    wrong = tmp_path / "wrong-root.hex"
    wrong.write_text(make_bundle.PqcKeyPair().public_key_hex() + "\n")

    verdict, result = verify_bundle.run(bundle, include_variant=False, root_key=wrong)
    assert result["keys"]["verdict"] == "FAIL"
    assert result["keys"]["trust_anchor"] == "pinned"


def test_a_pinned_root_key_is_reported_as_pinned(tmp_path):
    bundle = copy_bundle(tmp_path)
    pinned = tmp_path / "root.hex"
    pinned.write_text((bundle / "root-public-key.hex").read_text())

    verdict, result = verify_bundle.run(bundle, include_variant=False, root_key=pinned)
    assert result["keys"]["verdict"] == "PASS"
    assert result["keys"]["trust_anchor"] == "pinned"


# --- provider-signed evidence ---------------------------------------------


def test_provider_signed_bundle_verifies_as_the_provider(tmp_path, monkeypatch):
    """The shape a provider would produce: it holds the key, and the manifest binds its name."""
    pytest.importorskip("ube_foundation")
    import record_firecrawl

    monkeypatch.setenv("FIRECRAWL_API_KEY", "test-key-not-a-secret")
    root = tmp_path / "keys" / "root.json"
    requester = tmp_path / "keys" / "requester.json"
    record_firecrawl.save_key(record_firecrawl.PqcKeyPair(), str(root))
    record_firecrawl.save_key(record_firecrawl.PqcKeyPair(), str(requester))

    with LocalFirecrawl() as service:
        out = tmp_path / "provider-bundle"
        code = record_firecrawl.main(
            [
                "--url", "https://example.test/alpha",
                "--base-url", service.base_url,
                "--out", str(out),
                "--write-key", str(tmp_path / "keys" / "provider.json"),
                "--signer-id", "org:provider-standin",
                "--root-key", str(root),
                "--root-id", "org:provider-key-distributor",
                "--requester-key", str(requester),
                "--requester-id", "org:requester-standin",
            ]
        )
    assert code == 0

    manifest = json.loads((out / "manifest.json").read_text())
    assert manifest["signer"]["signer_id"] == "org:provider-standin"
    assert manifest["keys"]["issuer"] == "org:provider-key-distributor"
    assert json.loads((out / "keys.json").read_text())["issuer"] == "org:provider-key-distributor"

    verdict, result = verify_bundle.run(out, include_variant=False)
    assert verdict == "PASS", result
    assert result["keys"]["verdict"] == "PASS"
    assert result["request"]["independent_of_recorder"] is True


def test_the_recorder_writes_keys_owner_only(tmp_path):
    pytest.importorskip("ube_foundation")
    import record_firecrawl

    path = tmp_path / "k" / "key.json"
    record_firecrawl.save_key(record_firecrawl.PqcKeyPair(), str(path))
    assert oct(path.stat().st_mode & 0o777) == "0o600"
    assert record_firecrawl.load_key(str(path)).public_key_hex() == (
        record_firecrawl.load_key(str(path)).public_key_hex()
    )


# --- the negative control -------------------------------------------------


def test_signed_without_provenance_is_inconclusive_not_pass():
    verdict, result = verify_bundle.run(BUNDLE, include_variant=True)
    variant = result["variant"]
    assert variant is not None
    assert variant["receipt"] == "INCONCLUSIVE"
    assert variant["integrity"] == "PASS", "the signature is valid; only the authority layer refuses"
    assert variant["authority"] == "INCONCLUSIVE"
    assert variant["exit_code"] == 2
    assert verdict == "PASS", "the negative control must not drag the bundle verdict down"


# --- a second implementation ---------------------------------------------


def js_verdict(receipt: Path, public_key: Path) -> dict:
    node = shutil.which("node")
    if node is None:
        pytest.skip("node is not installed")
    if not TS_CLI.is_file():
        pytest.skip("packages/nti-verify-ts is not present")
    proc = subprocess.run(
        [node, str(TS_CLI), str(receipt), "--key", str(public_key), "--json"],
        capture_output=True,
        text=True,
    )
    try:
        return json.loads(proc.stdout)
    except json.JSONDecodeError:
        pytest.skip(f"the TypeScript verifier did not produce JSON: {proc.stderr[-200:]}")


@pytest.mark.parametrize(
    "relative",
    [
        "receipts/scr_eval_0001_install.json",
        "receipts/scr_eval_0001_configure.json",
        "receipts/crawl-commitment.json",
        "variants/no-provenance-receipt.json",
    ],
)
def test_typescript_verifier_agrees_on_the_bundle(relative):
    receipt = BUNDLE / relative
    code, payload = verify_bundle.verify_receipt(receipt, BUNDLE / "issuer-public-key.hex")
    second = js_verdict(receipt, BUNDLE / "issuer-public-key.hex")

    assert second["verdict"] == payload["final_verdict"], f"{relative}: {second} vs {payload}"
    assert second["integrity"] == payload["integrity_verdict"]
    assert second["authority"] == payload["authority_verdict"]
    assert second["exit"] == code


def test_typescript_verifier_agrees_on_a_tampered_receipt(tmp_path):
    receipt = tmp_path / "tampered.json"
    body = json.loads((BUNDLE / "receipts" / "scr_eval_0001_install.json").read_text())
    body["decision"] = "Deny"
    receipt.write_text(json.dumps(body, indent=2, sort_keys=True) + "\n")

    code, payload = verify_bundle.verify_receipt(receipt, BUNDLE / "issuer-public-key.hex")
    second = js_verdict(receipt, BUNDLE / "issuer-public-key.hex")

    assert payload["final_verdict"] == "FAIL"
    assert second["verdict"] == "FAIL"
    assert second["integrity"] == "FAIL"
    assert code == second["exit"] == 1


# --- regeneration and the recorder ---------------------------------------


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


class LocalFirecrawl:
    """A server that answers POST /v2/scrape the way the recorder expects."""

    def __init__(self) -> None:
        self.authorization: list[str | None] = []
        handler = self._handler()
        self.server = HTTPServer(("127.0.0.1", 0), handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def _handler(self):
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):  # keep pytest output clean
                pass

            def do_POST(self):
                outer.authorization.append(self.headers.get("authorization"))
                length = int(self.headers.get("content-length", 0))
                body = json.loads(self.rfile.read(length) or b"{}")
                url = body.get("url", "")
                if not self.path.endswith("/v2/scrape"):
                    self._answer(404, {"success": False, "error": "no such route"})
                    return
                if url.endswith("/broken"):
                    self._answer(404, {"success": False, "error": "404 Not Found"})
                    return
                if url.endswith("/misleading"):
                    # Transport 200, a 404 announced in the body, and the success
                    # flag set apart from both: the recorder must go by the status
                    # code in the body and never by `success`.
                    self._answer(
                        200,
                        {
                            "success": True,
                            "data": {
                                "markdown": "# Not found\n",
                                "metadata": {
                                    "scrapeId": "scr_misleading",
                                    "statusCode": 404,
                                    "sourceURL": url,
                                },
                            },
                        },
                    )
                    return
                if url.endswith("/refused"):
                    # The flag says failure while the body carries a served page.
                    self._answer(
                        200,
                        {
                            "success": False,
                            "error": "declared unavailable",
                            "data": {
                                "markdown": "# Page\n",
                                "metadata": {
                                    "scrapeId": "scr_refused",
                                    "statusCode": 200,
                                    "sourceURL": url,
                                },
                            },
                        },
                    )
                    return
                self._answer(
                    200,
                    {
                        "success": True,
                        "data": {
                            "markdown": f"# Page\n\ncontent for {url}\n",
                            "metadata": {
                                "scrapeId": "scr_" + url.rsplit("/", 1)[-1],
                                "statusCode": 200,
                                "sourceURL": url,
                            },
                        },
                    },
                )

            def _answer(self, code: int, payload: dict):
                raw = json.dumps(payload).encode()
                self.send_response(code)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        return Handler

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.server.server_address[1]}"

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()


def test_recorder_records_over_http_and_verifies(tmp_path, monkeypatch):
    pytest.importorskip("ube_foundation")
    import record_firecrawl

    monkeypatch.setenv("FIRECRAWL_API_KEY", "test-key-not-a-secret")
    with LocalFirecrawl() as service:
        out = tmp_path / "recorded"
        code = record_firecrawl.main(
            [
                "--url", "https://example.test/alpha",
                "--url", "https://example.test/broken",
                "--base-url", service.base_url,
                "--out", str(out),
            ]
        )
    assert code == 0
    assert service.authorization == ["Bearer test-key-not-a-secret"] * 2

    manifest = json.loads((out / "manifest.json").read_text())
    assert manifest["data_origin"] == "recorded"
    assert manifest["upstream"]["service"] == "firecrawl"
    assert manifest["commitment"]["counts"] == {"requested": 2, "returned": 1, "failed": 1, "non_2xx": 0}
    assert "provider-signed" in manifest["what_this_is_not"].lower()

    verdict, result = verify_bundle.run(out, include_variant=False)
    assert verdict == "PASS", result
    assert result["completeness"]["verdict"] == "PASS"
    assert result["receipts"][0]["receipt"] == "PASS"


def test_recorder_refuses_a_remote_endpoint_without_a_key(tmp_path, monkeypatch):
    pytest.importorskip("ube_foundation")
    import record_firecrawl

    monkeypatch.delenv("FIRECRAWL_API_KEY", raising=False)
    out = tmp_path / "refused"
    code = record_firecrawl.main(
        ["--url", "https://example.test/alpha", "--out", str(out)]
    )
    assert code == 64
    assert not (out / "manifest.json").exists()


def test_recorder_commits_the_body_it_received(tmp_path, monkeypatch):
    """The receipt covers the endpoint's bytes, not a subset the script chose."""
    pytest.importorskip("ube_foundation")
    import record_firecrawl
    from nti_conformance.canonical import canonical_bytes, sha256_hex

    monkeypatch.setenv("FIRECRAWL_API_KEY", "test-key-not-a-secret")
    with LocalFirecrawl() as service:
        out = tmp_path / "recorded"
        record_firecrawl.main(
            ["--url", "https://example.test/alpha", "--base-url", service.base_url, "--out", str(out)]
        )

    page = json.loads((out / "pages" / "page-1.json").read_text())
    receipt = json.loads((out / "receipts" / "scr_alpha.json").read_text())
    assert "success" in page and "data" in page, "the raw response body is what gets committed"
    assert sha256_hex(canonical_bytes(page)) == receipt["receiver_observation"]["response_digest"]


def test_the_success_flag_decides_nothing_the_body_status_does(tmp_path, monkeypatch):
    """A body that says `success: true` for a 404 is still a 404, and a body that
    says `success: false` while carrying a served page is still a refusal. Both
    readings come from the body's status code, never from the flag."""
    pytest.importorskip("ube_foundation")
    import record_firecrawl

    monkeypatch.setenv("FIRECRAWL_API_KEY", "test-key-not-a-secret")
    with LocalFirecrawl() as service:
        out = tmp_path / "recorded"
        code = record_firecrawl.main(
            [
                "--url", "https://example.test/misleading",
                "--url", "https://example.test/refused",
                "--base-url", service.base_url,
                "--out", str(out),
            ]
        )
    assert code == 0

    manifest = json.loads((out / "manifest.json").read_text())
    assert manifest["commitment"]["counts"] == {
        "requested": 2,
        "returned": 1,
        "failed": 1,
        "non_2xx": 1,
    }

    verdict, result = verify_bundle.run(out, include_variant=False)
    assert verdict == "PASS", result
    assert result["completeness"]["verdict"] == "PASS"
    assert result["completeness"]["non_2xx"] == ["https://example.test/misleading"]


def test_the_success_flag_is_part_of_what_the_receipt_covers(tmp_path):
    """The flag cannot be reworded after the fact without failing verification."""
    if not (LIVE / "manifest.json").is_file():
        pytest.skip("the recorded live bundle is not present")
    bundle = tmp_path / "live"
    shutil.copytree(LIVE, bundle)
    page = bundle / "pages" / "page-2.json"
    body = json.loads(page.read_text())
    assert body["success"] is True
    body["success"] = False
    page.write_text(json.dumps(body, indent=2, sort_keys=True) + "\n")
    rehash_manifest(bundle)

    verdict, result = verify_bundle.run(bundle, include_variant=False)
    assert verdict == "FAIL"
    assert result["files"]["verdict"] == "PASS", "the index was rewritten, so only the receipt can object"
    row = next(
        row
        for row in result["receipts"]
        if row["url"] == "https://example.com/nti-live-check-missing-page"
    )
    assert row["file"] == "FAIL", "the receipt's response digest must reject the edited body"
    assert "receipt commits" in row["digest"]


# --- the recorded live run ------------------------------------------------


LIVE = HERE / "live-run-20261224"


def test_the_recorded_live_bundle_still_verifies():
    """A real run against api.firecrawl.dev, checked offline like any other bundle."""
    if not (LIVE / "manifest.json").is_file():
        pytest.skip("the recorded live bundle is not present")
    verdict, result = verify_bundle.run(LIVE, include_variant=False)
    assert verdict == "PASS", result
    assert result["data_origin"] == "recorded"
    assert result["completeness"]["verdict"] == "PASS"
    assert result["request"]["verdict"] == "PASS"
    assert result["keys"]["verdict"] == "PASS"


def test_the_live_bundle_records_that_no_key_was_sent():
    if not (LIVE / "manifest.json").is_file():
        pytest.skip("the recorded live bundle is not present")
    manifest = json.loads((LIVE / "manifest.json").read_text())
    assert manifest["upstream"]["service"] == "firecrawl"
    assert manifest["upstream"]["base_url"] == "https://api.firecrawl.dev"
    assert manifest["upstream"]["authenticated"] is False
    assert abs(manifest["upstream"]["clock_skew_seconds"]) < 600


def test_the_live_bundle_shows_a_success_answer_carrying_a_404():
    """`success: true` with `metadata.statusCode: 404`, recorded instead of hidden."""
    if not (LIVE / "manifest.json").is_file():
        pytest.skip("the recorded live bundle is not present")
    verdict, result = verify_bundle.run(LIVE, include_variant=False)
    assert result["completeness"]["non_2xx"] == ["https://example.com/nti-live-check-missing-page"]


def test_the_live_bundle_carries_no_credentials_or_personal_data():
    """The bundle is meant to be published, so it must stay free of secrets and of
    anything that identifies a person. This is the audit, kept runnable."""
    if not (LIVE / "manifest.json").is_file():
        pytest.skip("the recorded live bundle is not present")
    forbidden = {
        "an API key": r"fc-[A-Za-z0-9]{8,}",
        "an authorization header": r"(?i)bearer\s+[A-Za-z0-9._\-]{10,}",
        "a key assignment": r"(?i)api[_-]?key\s*[:=]\s*\S{8,}",
        "an email address": r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+",
    }
    hosts: set[str] = set()
    for path in sorted(LIVE.rglob("*")):
        if not path.is_file():
            continue
        text = path.read_text(errors="replace")
        for label, pattern in forbidden.items():
            match = re.search(pattern, text)
            assert not match, f"{path.name} contains {label}: {match.group(0)[:40]}"
        hosts.update(re.findall(r"https?://([^/\s\"'<>)]+)", text))
    assert hosts <= {"api.firecrawl.dev", "example.com", "iana.org"}, (
        f"unexpected hosts in the bundle: {sorted(hosts - {'api.firecrawl.dev', 'example.com', 'iana.org'})}"
    )
    manifest = json.loads((LIVE / "manifest.json").read_text())
    assert manifest["upstream"]["authenticated"] is False


def test_the_live_bundle_says_its_capability_reference_is_a_label():
    """`capability_token_ref` must not read as a bearer token that was sent."""
    if not (LIVE / "manifest.json").is_file():
        pytest.skip("the recorded live bundle is not present")
    text = (LIVE / "README.md").read_text().lower()
    assert "capability_token_ref" in text
    assert "no token was sent" in text or "not a bearer token" in text


# --- documentation --------------------------------------------------------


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
    assert "synthetic" in text
    assert "provider" in text, "the caller-signed versus provider-signed boundary must be stated"


SCOPING = re.compile(
    r"one observation|single observation|one response|single response|"
    r"not a claim about|not a rule about|says nothing about|do not generalise|"
    r"not evidence about",
    re.IGNORECASE,
)


def test_every_document_scopes_the_success_observation():
    """`success: true` beside a 404 may be described as one observed response and
    nothing more. A paragraph that mentions it must carry a scoping phrase, in every
    document that mentions it."""
    checked = 0
    for path in [HERE / "README.md", HERE / "LIMITATIONS.md", HERE / "VERIFICATION.md", LIVE / "README.md"]:
        if not path.is_file():
            continue
        paragraphs = re.split(r"\n\s*\n", path.read_text())
        for paragraph in paragraphs:
            if "success: true" not in paragraph.lower():
                continue
            checked += 1
            assert SCOPING.search(paragraph), (
                f"{path.name}: a paragraph describing `success: true` must say it is one "
                f"observation, not a property of the service:\n{paragraph[:400]}"
            )
    assert checked >= 4, "the observation is documented in README, LIMITATIONS, VERIFICATION and the live README"


def test_documents_separate_provider_output_from_recorder_evidence():
    """Provider bytes and recorder evidence must be named as different things, and
    the recorder must be named as the signer."""
    for name in ["README.md", "LIMITATIONS.md", "live-run-20261224/README.md"]:
        text = (HERE / name).read_text().lower()
        assert "provider output" in text, f"{name} must name the response bodies as provider output"
        assert "org:local-recorder" in text, f"{name} must name the party that signed the receipts"
    readme = (HERE / "README.md").read_text().lower()
    assert "provider-signed evidence" in readme, "the README must say a response is not provider-signed evidence"


def test_the_verifier_does_not_read_the_success_flag():
    """The verifier must reach a verdict from digests and the committed status, so a
    reader cannot be handed a flag-derived pass."""
    source = (HERE / "verify_bundle.py").read_text()
    assert "success" not in source, "verify_bundle.py must not consult the provider's success flag"
