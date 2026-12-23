"""stdio transport: the original shape, one client, one pipe pair."""

from __future__ import annotations

import json
import sys

from .gate import Gate, log
from .jsonstrict import DuplicateKeyError, loads_strict


def serve(gate: Gate, downstream, max_bytes: int, hide_denied: bool) -> int:
    list_ids = set()

    def write(message):
        sys.stdout.write(json.dumps(message) + "\n")
        sys.stdout.flush()

    def on_message(message):
        # One reader for the child. Everything that is not a correlated reply
        # arrives here and goes to the client, filtered if asked.
        if hide_denied and message.get("id") in list_ids and isinstance(message.get("result"), dict):
            list_ids.discard(message["id"])
            message = gate.filter_tools(message)
        write(message)

    downstream.attach(on_message)

    stdin = sys.stdin.buffer
    while not downstream.stopped.is_set():
        raw = stdin.readline(max_bytes + 1)
        if not raw:
            break
        if len(raw) > max_bytes:
            if not raw.endswith(b"\n"):
                while True:
                    chunk = stdin.readline(max_bytes + 1)
                    if not chunk or chunk.endswith(b"\n"):
                        break
            log(f"dropped a message larger than {max_bytes} bytes")
            gate.refuse("message too large")
            continue

        line = raw.decode("utf-8", "replace").strip()
        if not line:
            continue
        try:
            message = loads_strict(line)
        except DuplicateKeyError as exc:
            log(f"dropped a message with a duplicate key: {exc.key}")
            gate.refuse(f"malformed: {exc}")
            continue
        except ValueError:
            log("dropped a line that is not JSON")
            continue
        if not isinstance(message, dict):
            log("dropped a JSON-RPC message that is not an object")
            continue

        method = message.get("method")
        if method == "tools/list" and "id" in message:
            list_ids.add(message["id"])

        if method == "tools/call":
            allowed, _reason, _digest, reply = gate.tools_call(message)
            if not allowed:
                write(reply)
                continue

        try:
            downstream.send(line, expect_reply="id" in message, call_id=message.get("id"))
        except Exception:
            log("downstream closed its input, stopping")
            return 1

    died = downstream.stopped.is_set()
    downstream.close()
    # A child that died under us is a failure a supervisor needs to see; a client
    # that closed its own stdin is not.
    return 0 if (downstream.proc.returncode == 0 and not died) else 1
