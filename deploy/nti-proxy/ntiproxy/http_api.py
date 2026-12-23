"""Streamable HTTP transport for MCP clients that cannot spawn a process.

Same gate, same receipts, one extra question the stdio path never has to ask:
who is calling. When an OIDC issuer is configured the bearer token is checked
against the provider's keys and the `sub` claim goes into the receipt, so a
receipt says which authenticated identity asked for the call. Without an issuer
the transport refuses to start unless the operator set
NTI_HTTP_ALLOW_ANONYMOUS=1, because an unauthenticated gate on a network socket
is a gate anyone can use.

Limits are deliberate: body size, request timeout, concurrency, and a cap on how
many unauthenticated refusals per minute may be written to the log. The last one
keeps a stranger with a socket from filling the evidence file.
"""

from __future__ import annotations

import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .gate import Gate, DownstreamError, id_key, log
from .jsonstrict import DuplicateKeyError, loads_strict

MAX_REFUSAL_RECEIPTS_PER_MINUTE = 120


class _RefusalBudget:
    def __init__(self, limit=MAX_REFUSAL_RECEIPTS_PER_MINUTE):
        self.limit = limit
        self.lock = threading.Lock()
        self.minute = -1
        self.count = 0

    def allow(self):
        minute = int(time.time() // 60)
        with self.lock:
            if minute != self.minute:
                self.minute = minute
                self.count = 0
            if self.count >= self.limit:
                return False
            self.count += 1
            return True


def make_handler(gate: Gate, downstream, settings, verifier, refusal_budget):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = "nti-proxy"

        def log_message(self, fmt, *args):  # noqa: A003 - silence default access log
            return

        # --- helpers -------------------------------------------------------
        def _send(self, status, payload=None, headers=None, content_type="application/json"):
            body = b"" if payload is None else (
                payload if isinstance(payload, bytes) else json.dumps(payload).encode("utf-8")
            )
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            for key, value in (headers or {}).items():
                self.send_header(key, value)
            self.end_headers()
            if body:
                self.wfile.write(body)

        def _error(self, status, message, headers=None):
            self._send(status, {"error": message}, headers=headers)

        def _caller(self):
            """Return (caller, None) or (None, error_message)."""
            header = self.headers.get("Authorization", "")
            if verifier is None:
                return None, None
            if not header.lower().startswith("bearer "):
                return None, "missing bearer token"
            token = header.split(" ", 1)[1].strip()
            try:
                claims = verifier.check(token)
            except Exception as exc:  # OidcError and anything it wraps
                return None, str(exc)
            return claims.get("sub"), None

        def _read_body(self):
            length = self.headers.get("Content-Length")
            if length is None:
                return None, "Content-Length is required"
            try:
                size = int(length)
            except ValueError:
                return None, "Content-Length is not a number"
            if size < 0:
                return None, "Content-Length is negative"
            if size > settings["max_bytes"]:
                # Refuse before reading: the socket stays shut rather than having
                # the proxy absorb a body it has already decided to reject.
                self.close_connection = True
                return None, "body too large"
            return self.rfile.read(size), None

        def _record_refusal(self, status, message, caller=None):
            if refusal_budget.allow():
                try:
                    gate.refuse(f"http {status}: {message}", caller=caller)
                except OSError:
                    pass

        def _refuse_and_record(self, status, message, caller=None, headers=None):
            self._record_refusal(status, message, caller=caller)
            self._error(status, message, headers=headers)

        # --- routes --------------------------------------------------------
        def do_GET(self):  # noqa: N802 - BaseHTTPRequestHandler API
            if self.path.split("?")[0] == "/healthz":
                self._send(
                    200,
                    {
                        "status": "ok",
                        "version": settings["version"],
                        "auth": "oidc" if verifier is not None else "anonymous",
                        "receipts": settings["receipts_path"],
                        "session": gate.session_id,
                    },
                )
                return
            if self.path.split("?")[0] in ("/mcp", "/"):
                self._send(
                    405,
                    {"error": "this proxy answers POST and does not hold an SSE stream open"},
                    headers={"Allow": "POST"},
                )
                return
            self._send(404, {"error": "not found"})

        def do_POST(self):  # noqa: N802 - BaseHTTPRequestHandler API
            started = time.time()
            path = self.path.split("?")[0]
            if path not in ("/mcp", "/"):
                self._send(404, {"error": "not found"})
                return
            if not settings["slots"].acquire(blocking=False):
                self._send(503, {"error": "too many concurrent requests"}, headers={"Retry-After": "1"})
                return
            try:
                self._handle_mcp(started)
            finally:
                settings["slots"].release()

        def _handle_mcp(self, started):
            caller, auth_error = self._caller()
            if auth_error is not None:
                self._refuse_and_record(
                    401,
                    auth_error,
                    headers={"WWW-Authenticate": 'Bearer error="invalid_token"'},
                )
                return

            body, error = self._read_body()
            if error is not None:
                status = 413 if error == "body too large" else 411 if "Content-Length" in error else 400
                self._refuse_and_record(status, error, caller=caller)
                return

            try:
                document = loads_strict(body.decode("utf-8"))
            except DuplicateKeyError as exc:
                self._record_refusal(400, str(exc), caller=caller)
                self._send(
                    400,
                    {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(exc)}},
                )
                return
            except (UnicodeDecodeError, ValueError) as exc:
                self._record_refusal(400, f"body is not JSON: {exc}", caller=caller)
                self._send(
                    400,
                    {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "parse error"}},
                )
                return

            batch = isinstance(document, list)
            messages = document if batch else [document]
            if not messages or not all(isinstance(item, dict) for item in messages):
                self._refuse_and_record(400, "body must be a JSON-RPC object or array of objects", caller=caller)
                return

            replies = []
            notifications = 0
            initialized = False
            for message in messages:
                reply = self._one(message, caller)
                if reply is None:
                    notifications += 1
                elif reply is not False:
                    replies.append(reply)
                if message.get("method") == "initialize":
                    initialized = True

            if replies:
                payload = replies if batch else replies[0]
                headers = {"Mcp-Session-Id": gate.session_id} if initialized else {}
                accept = self.headers.get("Accept", "")
                if not batch and "text/event-stream" in accept:
                    body = f"event: message\ndata: {json.dumps(payload)}\n\n".encode("utf-8")
                    self._send(200, body, headers=headers, content_type="text/event-stream")
                else:
                    self._send(200, payload, headers=headers)
            else:
                self._send(202, None)
            log(f"http {self.command} {self.path} {len(messages)} msg caller={caller!r} {int((time.time()-started)*1000)}ms")

        def _one(self, message, caller):
            """Return a reply dict, False for 'handled, no reply', or None for a notification."""
            method = message.get("method")
            has_id = "id" in message
            if method == "initialize" and has_id:
                try:
                    reply = downstream.request(message)
                except DownstreamError as exc:
                    gate.refuse(f"downstream: {exc}", call_id=message.get("id"), caller=caller)
                    return self._rpc_error(message.get("id"), -32000, str(exc))
                self._saw_initialize = True
                return reply

            if method == "tools/call":
                allowed, _reason, _digest, reply = gate.tools_call(message, caller=caller)
                if not allowed:
                    return reply

            if not has_id:
                try:
                    downstream.send(json.dumps(message), expect_reply=False)
                except DownstreamError as exc:
                    gate.refuse(f"downstream: {exc}", caller=caller)
                    return False
                return None

            try:
                reply = downstream.request(message)
            except DownstreamError as exc:
                gate.refuse(f"downstream: {exc}", call_id=message.get("id"), caller=caller)
                return self._rpc_error(message.get("id"), -32000, str(exc))
            if method == "tools/list" and settings["hide_denied"]:
                reply = gate.filter_tools(reply)
            return reply

        @staticmethod
        def _rpc_error(call_id, code, message):
            return {"jsonrpc": "2.0", "id": call_id, "error": {"code": code, "message": message}}

    return Handler


def serve(gate: Gate, downstream, settings, verifier) -> int:
    handler = make_handler(gate, downstream, settings, verifier, _RefusalBudget())
    server = ThreadingHTTPServer((settings["host"], settings["port"]), handler)
    server.daemon_threads = True
    host, port = server.server_address[:2]
    log(f"listening on http://{host}:{port}/mcp auth={'oidc' if verifier else 'anonymous'}")
    try:
        server.serve_forever(poll_interval=0.2)
    except KeyboardInterrupt:
        pass
    finally:
        server.shutdown()
        server.server_close()
    return 0
