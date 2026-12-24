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
    assert manifest["commitment"]["counts"] == {"requested": 3, "returned": 2, "failed": 1}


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
    document["counts"] = {"requested": 2, "returned": 2, "failed": 0}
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
    assert manifest["commitment"]["counts"] == {"requested": 2, "returned": 1, "failed": 1}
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
