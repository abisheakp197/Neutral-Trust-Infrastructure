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
    python proxy.py --disclose receipts.jsonl --hash H --args call.json --paths ticket_id
    python proxy.py --verify-disclosure bundle.json --root <field root>
    python proxy.py --receipts receipts.jsonl --reconcile server.jsonl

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
import json
import os
import signal
import sys
import threading
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from ntiproxy import commit, http_api, jsonstrict, reconcile, stdio  # noqa: E402
from ntiproxy.gate import Downstream, DownstreamError, Gate, log, read_settings  # noqa: E402
from ntiproxy.oidc import OidcError, OidcVerifier  # noqa: E402
from ntiproxy.policy import PolicyError, load_policy  # noqa: E402
from ntiproxy.receipts import Receipts, load_signer, verify_receipts  # noqa: E402
from ntiproxy.redact import Redactor  # noqa: E402

loads_strict = jsonstrict.loads_strict

VERSION = "0.3.0"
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


def reconcile_command(receipts_path, ledger_path, as_json):
    """Report every disagreement between the gate's log and the server's log."""
    try:
        report = reconcile.reconcile(receipts_path, ledger_path)
    except (OSError, ValueError) as exc:
        log(str(exc))
        return 2
    if as_json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        findings = report["findings"]
        print(f"verdict: {report['verdict']}")
        print(f"  receipts: {report['receipts']}  server entries: {report['ledger_entries']}  "
              f"matched: {report['matched']}  refused before the server: {report['refused_never_forwarded']}")
        for kind in (reconcile.BYPASS, reconcile.EXECUTED_AFTER_DENIAL, reconcile.UNEXPLAINED):
            for finding in findings[kind]:
                where = finding.get("ledger_line") or finding.get("receipt", "")[:16]
                print(f"  {kind}: {where} tool={finding.get('tool')!r} {finding['why']}")
        if report["repeated_argument_sets"]:
            print(f"  note: {len(report['repeated_argument_sets'])} argument digests repeat in the "
                  "server log; identical calls are indistinguishable from a replay by digest alone")
    return reconcile.exit_code(report)


def disclose(receipts_path, record_hash, args_path, paths):
    """Print a bundle that reveals the named fields and nothing else."""
    if not record_hash or not args_path or not paths:
        log("--disclose needs --hash, --args and --paths")
        return 2
    try:
        record = find_receipt(receipts_path, record_hash)
    except (OSError, ValueError) as exc:
        log(f"cannot read {receipts_path}: {exc}")
        return 2
    if record is None:
        log(f"no receipt with hash {record_hash}")
        return 1
    root = record.get("args_merkle_root")
    if not root:
        log(f"receipt {record_hash[:16]} is version {record.get('v')} and commits to no field root")
        return 1
    try:
        original = loads_strict(Path(args_path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        log(f"cannot read {args_path}: {exc}")
        return 2
    wanted = [path.strip() for path in paths.split(",") if path.strip()]
    try:
        bundle = commit.build(original, wanted, record.get("args_sha256"))
    except KeyError as exc:
        log(str(exc))
        return 1
    if bundle["root"] != root:
        log(
            "these arguments are not the ones this receipt commits to: the field root differs, "
            "so a bundle built from them would prove nothing"
        )
        return 1
    print(json.dumps(bundle, indent=2, sort_keys=True))
    return 0


def verify_disclosure(bundle_path, expected_root):
    try:
        bundle = loads_strict(Path(bundle_path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        log(f"cannot read {bundle_path}: {exc}")
        return 2
    ok, problems = commit.verify(bundle, expected_root)
    for problem in problems:
        print(f"problem: {problem}")
    if not ok:
        return 1
    paths = ", ".join(sorted(field["path"] for field in bundle["fields"]))
    print(f"disclosure ok: {paths} under root {bundle['root']}")
    return 0


def find_receipt(path, record_hash):
    for line in open(path, encoding="utf-8"):
        line = line.strip()
        if not line:
            continue
        record = loads_strict(line)
        if isinstance(record, dict) and record.get("hash") == record_hash:
            return record
    return None


def main(argv=None):
    parser = argparse.ArgumentParser(prog="nti-proxy", description="deny-by-default gate for MCP tool calls")
    parser.add_argument("--version", action="store_true")
    parser.add_argument("--check", action="store_true", help="validate the policy and exit")
    parser.add_argument("--verify", metavar="RECEIPTS", help="verify a receipt log and exit")
    parser.add_argument("--require-signature", action="store_true", help="fail if any record is unsigned")
    parser.add_argument("--http", metavar="HOST:PORT", help="serve streamable HTTP instead of stdio")
    parser.add_argument("--disclose", metavar="RECEIPTS", help="build a disclosure bundle for one receipt")
    parser.add_argument("--hash", metavar="HEX", help="receipt hash to disclose")
    parser.add_argument("--args", metavar="FILE", help="the original arguments, as JSON")
    parser.add_argument("--paths", metavar="LIST", help="comma-separated argument paths to reveal")
    parser.add_argument("--verify-disclosure", metavar="BUNDLE", help="verify a disclosure bundle")
    parser.add_argument("--root", metavar="HEX", help="the field root the receipt signs")
    parser.add_argument("--receipts", metavar="PATH", help="receipt log to read (default: NTI_RECEIPTS)")
    parser.add_argument("--reconcile", metavar="LEDGER",
                        help="reconcile a receipt log against the tool server's own log")
    parser.add_argument("--json", action="store_true", help="print the reconciliation report as JSON")
    args = parser.parse_args(argv)

    if args.version:
        print(VERSION)
        return 0

    receipts_path = args.receipts or os.environ.get("NTI_RECEIPTS", "receipts.jsonl")

    if args.disclose:
        return disclose(args.disclose, args.hash, args.args, args.paths)

    if args.verify_disclosure:
        return verify_disclosure(args.verify_disclosure, args.root)

    if args.reconcile:
        return reconcile_command(receipts_path, args.reconcile, args.json)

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
