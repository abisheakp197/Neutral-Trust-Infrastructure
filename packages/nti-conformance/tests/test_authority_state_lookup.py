"""Tests for the live authority-state transport.

The transport is deliberately separate from the signature check: these tests
prove that the caller can fetch bytes, and that a fetch cannot be mistaken for
verified evidence.
"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from nti_conformance import cli
from nti_conformance.authority_state_lookup import (
    AuthorityStateLookupError,
    InvalidAuthorityStateURL,
    fetch_authority_state,
)

VECTORS = Path(__file__).resolve().parents[3] / "interop" / "authorization-v7-vectors"


class _StateHandler(BaseHTTPRequestHandler):
    server: "_StateServer"

    def do_GET(self) -> None:  # noqa: N802 - http.server's spelling
        body = self.server.body
        self.send_response(self.server.status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args) -> None:  # noqa: A002 - stdlib signature
        return


class _StateServer(ThreadingHTTPServer):
    body: bytes
    status: int


@pytest.fixture
def state_server():
    server = _StateServer(("127.0.0.1", 0), _StateHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        thread.join(timeout=5)
        server.server_close()


def _url(server: _StateServer) -> str:
    return f"http://127.0.0.1:{server.server_port}/authority-state.json"


def test_fetches_a_json_object(state_server: _StateServer) -> None:
    document = {"schema": "nti.authority-state/1", "authorization_id": "sha256:example"}
    state_server.body = json.dumps(document).encode()
    state_server.status = 200
    assert fetch_authority_state(_url(state_server)) == document


def test_rejects_a_non_object_body(state_server: _StateServer) -> None:
    state_server.body = b'["not", "an", "object"]'
    state_server.status = 200
    with pytest.raises(AuthorityStateLookupError, match="not a JSON object"):
        fetch_authority_state(_url(state_server))


def test_rejects_a_body_over_the_limit(state_server: _StateServer) -> None:
    state_server.body = b"{}"
    state_server.status = 200
    with pytest.raises(AuthorityStateLookupError, match="declared 2 bytes|larger than"):
        fetch_authority_state(_url(state_server), max_bytes=1)


def test_rejects_a_redirect_to_another_scheme(state_server: _StateServer) -> None:
    state_server.body = b"{}"
    state_server.status = 302
    with pytest.raises(AuthorityStateLookupError, match="HTTP 302"):
        fetch_authority_state(_url(state_server))


def test_rejects_a_non_http_url() -> None:
    with pytest.raises(InvalidAuthorityStateURL, match="http or https"):
        fetch_authority_state("file:///etc/passwd")


def test_rejects_url_userinfo() -> None:
    with pytest.raises(InvalidAuthorityStateURL, match="userinfo"):
        fetch_authority_state("https://user:secret@example.test/state.json")


def test_the_cli_reads_a_live_state_and_reports_its_source(state_server: _StateServer, capsys) -> None:
    case = VECTORS / "01-established"
    state_server.body = (case / "authority-state.json").read_bytes()
    state_server.status = 200
    code = cli.main([
        "--receipt", str(case / "receipt.json"),
        "--public-key", str(case / "receipt.pub"),
        "--keyring", str(case / "keyring.json"),
        "--policy-file", str(case / "policy.json"),
        "--admission", str(case / "admission.json"),
        "--signer-key-id", "sha256:55338e648d9c57473ac2fd6ca28175d06486720e0d5f2deb9f9b8b5a881750bf",
        "--authority-state-url", _url(state_server),
        "--require-authorized-execution",
        "--json",
    ])
    out = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert code == 0
    assert out["final_verdict"] == "PASS"
    assert out["claims"]["time"]["authority_state"]["selected_source"] == _url(state_server)


def test_a_failed_live_lookup_is_an_evidence_gap_not_a_usage_error(capsys) -> None:
    case = VECTORS / "01-established"
    code = cli.main([
        "--receipt", str(case / "receipt.json"),
        "--public-key", str(case / "receipt.pub"),
        "--keyring", str(case / "keyring.json"),
        "--policy-file", str(case / "policy.json"),
        "--admission", str(case / "admission.json"),
        "--signer-key-id", "sha256:55338e648d9c57473ac2fd6ca28175d06486720e0d5f2deb9f9b8b5a881750bf",
        "--authority-state-url", "http://127.0.0.1:1/state.json",
        "--authority-state-timeout", "0.05",
        "--require-authorized-execution",
    ])
    captured = capsys.readouterr()
    assert code == 2
    assert "was not read" in captured.err
    assert "INCONCLUSIVE" in captured.out
