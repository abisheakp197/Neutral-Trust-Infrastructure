"""The decision point, shared by both transports.

One downstream MCP server, one policy, one receipt log. The stdio transport and
the HTTP transport must make exactly the same decision for the same call, so the
decision lives here and the transports only carry bytes.
"""

from __future__ import annotations

import json
import os
import shlex
import subprocess
import sys
import threading
import time
import uuid
from queue import Empty, Queue

from . import commit
from .jsonstrict import DuplicateKeyError, loads_strict
from .policy import evaluate, name_allowed


def log(message):
    sys.stderr.write(f"nti-proxy: {message}\n")
    sys.stderr.flush()


def id_key(value):
    return json.dumps(value, sort_keys=True)


class DownstreamError(Exception):
    pass


class Downstream:
    """A stdio MCP server, with request/response correlation for the HTTP side."""

    def __init__(self, command, max_bytes, reply_timeout, on_message=None):
        self.max_bytes = max_bytes
        self.reply_timeout = reply_timeout
        self.on_message = on_message
        self._buffer = []
        self.forwarded = set()
        self.pending = {}
        self.lock = threading.Lock()
        self.write_lock = threading.Lock()
        self.stopped = threading.Event()
        try:
            self.proc = subprocess.Popen(
                shlex.split(command),
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=sys.stderr,
                text=True,
                encoding="utf-8",
                bufsize=1,
            )
        except OSError as exc:
            raise DownstreamError(f"cannot start downstream: {exc}") from exc
        self.reader = threading.Thread(target=self._read, daemon=True)
        self.reader.start()

    def _deliver(self, message):
        callback = self.on_message
        if callback is None:
            with self.lock:
                if len(self._buffer) < 256:
                    self._buffer.append(message)
                else:
                    log("dropped a server message: startup buffer is full")
            return
        callback(message)

    def _read(self):
        for line in self.proc.stdout:
            line = line.strip()
            if not line:
                continue
            try:
                message = loads_strict(line)
            except (DuplicateKeyError, ValueError):
                # A reply this proxy cannot read unambiguously cannot be handed to
                # a client as if it were a reply.
                log("downstream sent a message this proxy cannot parse unambiguously")
                continue
            if not isinstance(message, dict):
                continue

            if "id" in message and ("result" in message or "error" in message):
                key = id_key(message["id"])
                with self.lock:
                    queue = self.pending.pop(key, None)
                    forwarded = key in self.forwarded
                    self.forwarded.discard(key)
                if queue is not None:
                    queue.put(message)
                    continue
                if forwarded:
                    self._deliver(message)
                    continue
                log("downstream sent a reply nobody is waiting for")
                continue

            self._deliver(message)
        self.stopped.set()
        with self.lock:
            for queue in self.pending.values():
                queue.put(None)
            self.pending.clear()

    def attach(self, callback):
        """Deliver everything, including what arrived before the transport existed."""
        with self.lock:
            self.on_message = callback
            buffered, self._buffer = self._buffer, []
        for message in buffered:
            callback(message)

    def send(self, payload: str, expect_reply: bool = False, call_id=None):
        if self.proc.poll() is not None:
            raise DownstreamError("downstream exited")
        if expect_reply:
            with self.lock:
                self.forwarded.add(id_key(call_id))
                if len(self.forwarded) > 4096:
                    # A client that never reads its replies must not grow this set
                    # without bound; old ids stop being answers to anything.
                    self.forwarded.clear()
        with self.write_lock:
            try:
                self.proc.stdin.write(payload + "\n")
                self.proc.stdin.flush()
            except (BrokenPipeError, ValueError) as exc:
                raise DownstreamError("downstream closed its input") from exc

    def request(self, message):
        key = id_key(message["id"])
        queue = Queue(maxsize=1)
        with self.lock:
            self.pending[key] = queue
        try:
            self.send(json.dumps(message))
            reply = queue.get(timeout=self.reply_timeout)
        except Empty:
            with self.lock:
                self.pending.pop(key, None)
            raise DownstreamError(f"downstream did not answer within {self.reply_timeout}s")
        if reply is None:
            raise DownstreamError("downstream stopped while the request was in flight")
        return reply

    def close(self):
        try:
            self.proc.stdin.close()
        except (OSError, ValueError):
            pass
        try:
            self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
        self.reader.join(timeout=5)


class Gate:
    def __init__(self, policy, receipts, redactor):
        self.policy = policy
        self.receipts = receipts
        self.redactor = redactor
        self.session_id = uuid.uuid4().hex

    def tools_call(self, message, caller=None):
        """Decide a tools/call, write the receipt, return (allowed, reason, digest, reply_body)."""
        params = message.get("params") or {}
        tool = params.get("name", "")
        if not isinstance(tool, str):
            tool = str(tool)
        args = params.get("arguments") or {}
        if not isinstance(args, dict):
            args = {"_value": args}
        allowed, reason = evaluate(self.policy, tool, args)
        redacted, args_sha256 = self.redactor.apply(args)
        digest = self.receipts.append(
            tool,
            redacted,
            args_sha256,
            allowed,
            reason,
            message.get("id"),
            caller,
            args_merkle_root=_commit(args),
        )
        if allowed:
            return True, reason, digest, None
        reply = {
            "jsonrpc": "2.0",
            "id": message.get("id"),
            "result": {
                "content": [{"type": "text", "text": f"Denied by NTI: {reason} (receipt {digest[:16]})"}],
                "isError": True,
            },
        }
        return False, reason, digest, reply

    def filter_tools(self, message):
        if message.get("id") is None or "result" not in message:
            return message
        result = message.get("result")
        if not isinstance(result, dict):
            return message
        tools = result.get("tools")
        if not isinstance(tools, list):
            return message
        result["tools"] = [
            tool for tool in tools if isinstance(tool, dict) and name_allowed(self.policy, str(tool.get("name", "")))
        ]
        return message

    def refuse(self, reason, call_id=None, caller=None, tool=""):
        """Record a refusal that never reached policy: malformed input, auth failure."""
        redacted, args_sha256 = self.redactor.apply({})
        return self.receipts.append(tool, redacted, args_sha256, False, reason, call_id, caller)


def _commit(args):
    """The field root, or None when the arguments are too large to commit to.

    A call with thousands of fields still needs a receipt, so it falls back to a
    version 2 record with no disclosure claim rather than no record at all. The
    absence is visible: the field is simply not there.
    """
    try:
        return commit.field_root(args)
    except (ValueError, RecursionError) as exc:
        log(f"no field commitment for this call: {exc}")
        return None


def hide_denied_calls(env_value):
    return env_value == "1"


def read_settings():
    max_bytes = int(os.environ.get("NTI_MAX_MESSAGE_BYTES", 4 * 1024 * 1024))
    reply_timeout = float(os.environ.get("NTI_REPLY_TIMEOUT", 30))
    return max_bytes, reply_timeout
