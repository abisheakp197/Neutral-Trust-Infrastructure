"""nti-proxy: a deny-by-default gate for MCP tool calls.

Sits between any MCP client and any MCP server. Every tools/call is checked
against a policy before it reaches the server, and every decision is written to a
hash-chained receipt log, signed when a key is configured.

    NTI_DOWNSTREAM="npx -y @modelcontextprotocol/server-filesystem /srv" \
    NTI_POLICY=policy.json \
    NTI_PQ_KEY=~/.nti/agent.key \
    python proxy.py

    python proxy.py --check                            # validate the policy
    python proxy.py --verify receipts.jsonl            # verify chain and signatures
    python proxy.py --verify receipts.jsonl --require-signature
    python proxy.py --http 127.0.0.1:8080              # streamable HTTP instead of stdio

Environment:
    NTI_DOWNSTREAM          command that starts the real MCP server (required)
    NTI_POLICY              policy file (default: policy.json)
    NTI_RECEIPTS            receipt log (default: receipts.jsonl)
    NTI_PQ_KEY              ML-DSA-87 key file; generated on first use
    NTI_HMAC_KEY            hex key for HMAC receipts when NTI_PQ_KEY is unset
    NTI_MAX_MESSAGE_BYTES   largest accepted JSON-RPC line (default 4 MiB)
    NTI_HIDE_DENIED_TOOLS   "1" removes refused tools from tools/list
    NTI_HTTP_LISTEN         host:port to serve streamable HTTP (or pass --http)
    NTI_HTTP_ALLOW_ANONYMOUS  "1" allows HTTP without OIDC; loopback only
    NTI_HTTP_MAX_CONCURRENCY  concurrent HTTP requests (default 16)
    NTI_OIDC_ISSUER         required `iss` claim
    NTI_OIDC_JWKS           https URL or file path of the provider's key set
    NTI_OIDC_AUDIENCE       required `aud` claim
    NTI_OIDC_ALGS           comma-separated, default RS256
    NTI_OIDC_ALLOW_INSECURE "1" allows an http:// JWKS (tests, local keys)
    NTI_REPLY_TIMEOUT       seconds to wait for a downstream reply (default 30)

Redaction of the arguments stored in the receipt is set in the policy file:

    {"receipts": {"redaction": {"mode": "hash", "keep": [], "keys": "names"}}}
"""

from __future__ import annotations

import argparse
import os
import signal
import sys
import threading

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from ntiproxy import http_api, stdio  # noqa: E402
from ntiproxy.gate import Downstream, DownstreamError, Gate, log, read_settings  # noqa: E402
from ntiproxy.oidc import OidcError, OidcVerifier  # noqa: E402
from ntiproxy.policy import PolicyError, load_policy  # noqa: E402
from ntiproxy.receipts import Receipts, load_signer, verify_receipts  # noqa: E402
from ntiproxy.redact import Redactor  # noqa: E402

VERSION = "0.2.0"
LOOPBACK = {"127.0.0.1", "localhost", "::1"}


def parse_listen(value):
    if value.count(":") != 1:
        raise ValueError("expected host:port")
    host, port = value.rsplit(":", 1)
    return host, int(port)


def build_verifier():
    issuer = os.environ.get("NTI_OIDC_ISSUER")
    jwks = os.environ.get("NTI_OIDC_JWKS")
    if not issuer or not jwks:
        return None
    algs = tuple(a.strip() for a in os.environ.get("NTI_OIDC_ALGS", "RS256").split(",") if a.strip())
    return OidcVerifier(
        issuer=issuer,
        jwks_source=jwks,
        audience=os.environ.get("NTI_OIDC_AUDIENCE"),
        algs=algs,
        allow_insecure=os.environ.get("NTI_OIDC_ALLOW_INSECURE") == "1",
    )


def run_stdio(policy, receipts, redactor, max_bytes, reply_timeout, hide_denied):
    command = os.environ.get("NTI_DOWNSTREAM")
    if not command:
        log("NTI_DOWNSTREAM is required")
        return 2
    try:
        downstream = Downstream(command, max_bytes, reply_timeout)
    except DownstreamError as exc:
        log(str(exc))
        return 2
    gate = Gate(policy, receipts, redactor)
    terminating = threading.Event()

    def stop(*_):
        terminating.set()
        downstream.stopped.set()
        try:
            downstream.proc.terminate()
        except OSError:
            pass

    for name in ("SIGTERM", "SIGINT"):
        if hasattr(signal, name):
            signal.signal(getattr(signal, name), stop)

    code = stdio.serve(gate, downstream, max_bytes, hide_denied)
    return 0 if terminating.is_set() else code


def run_http(policy, receipts, redactor, max_bytes, reply_timeout, hide_denied, listen, settings):
    command = os.environ.get("NTI_DOWNSTREAM")
    if not command:
        log("NTI_DOWNSTREAM is required")
        return 2
    try:
        verifier = build_verifier()
    except OidcError as exc:
        log(str(exc))
        return 2
    host, port = listen
    if verifier is None and host not in LOOPBACK:
        log(
            f"refusing to listen on {host} without OIDC: an unauthenticated gate on a network "
            "socket is a gate anyone can use. Set NTI_OIDC_ISSUER and NTI_OIDC_JWKS, or bind "
            "loopback and put your own authenticating proxy in front"
        )
        return 2
    if verifier is None and os.environ.get("NTI_HTTP_ALLOW_ANONYMOUS") != "1":
        log(
            "HTTP mode without OIDC is refused unless NTI_HTTP_ALLOW_ANONYMOUS=1 is set; the "
            "stdio transport needs no such switch because the operating system already decides "
            "who can start the process"
        )
        return 2
    try:
        downstream = Downstream(command, max_bytes, reply_timeout)
    except DownstreamError as exc:
        log(str(exc))
        return 2
    gate = Gate(policy, receipts, redactor)
    settings.update(
        {
            "host": host,
            "port": port,
            "max_bytes": max_bytes,
            "hide_denied": hide_denied,
            "slots": threading.BoundedSemaphore(int(os.environ.get("NTI_HTTP_MAX_CONCURRENCY", 16))),
        }
    )
    return http_api.serve(gate, downstream, settings, verifier)


def main(argv=None):
    parser = argparse.ArgumentParser(prog="nti-proxy", description="deny-by-default gate for MCP tool calls")
    parser.add_argument("--version", action="store_true")
    parser.add_argument("--check", action="store_true", help="validate the policy and exit")
    parser.add_argument("--verify", metavar="RECEIPTS", help="verify a receipt log and exit")
    parser.add_argument("--require-signature", action="store_true", help="fail if any record is unsigned")
    parser.add_argument("--http", metavar="HOST:PORT", help="serve streamable HTTP instead of stdio")
    args = parser.parse_args(argv)

    if args.version:
        print(VERSION)
        return 0

    if args.verify:
        ok, message = verify_receipts(args.verify, require_signature=args.require_signature)
        print(message)
        return 0 if ok else 1

    try:
        policy = load_policy(os.environ.get("NTI_POLICY", "policy.json"))
    except PolicyError as exc:
        log(str(exc))
        return 1 if args.check else 2

    redactor = Redactor.from_policy(policy)
    if args.check:
        print(
            f"policy ok: default={policy['default']} allow={len(policy['allow'])} "
            f"deny={len(policy['deny'])} rules={len(policy['rules'])} redaction={redactor.describe()}"
        )
        return 0

    max_bytes, reply_timeout = read_settings()
    hide_denied = os.environ.get("NTI_HIDE_DENIED_TOOLS", "0") == "1"
    receipts_path = os.environ.get("NTI_RECEIPTS", "receipts.jsonl")
    receipts = Receipts(receipts_path, load_signer(log))
    settings = {"version": VERSION, "receipts_path": receipts_path}

    listen = args.http or os.environ.get("NTI_HTTP_LISTEN")
    if listen:
        try:
            host_port = parse_listen(listen)
        except ValueError as exc:
            log(f"bad listen address {listen!r}: {exc}")
            return 2
        return run_http(policy, receipts, redactor, max_bytes, reply_timeout, hide_denied, host_port, settings)

    return run_stdio(policy, receipts, redactor, max_bytes, reply_timeout, hide_denied)


if __name__ == "__main__":
    sys.exit(main())
