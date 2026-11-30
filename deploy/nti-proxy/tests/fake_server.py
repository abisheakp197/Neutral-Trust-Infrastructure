#!/usr/bin/env python3
"""Minimal MCP server used by the proxy tests. Records the calls it receives."""
import json
import os
import sys

LOG = os.environ.get("FAKE_CALLS")


def reply(message):
    sys.stdout.write(json.dumps(message) + "\n")
    sys.stdout.flush()


def main():
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        message = json.loads(line)
        method = message.get("method")
        call_id = message.get("id")

        if method == "initialize":
            reply(
                {
                    "jsonrpc": "2.0",
                    "id": call_id,
                    "result": {
                        "protocolVersion": "2025-06-18",
                        "capabilities": {"tools": {}},
                        "serverInfo": {"name": "fake", "version": "1.0.0"},
                    },
                }
            )
        elif method == "tools/list":
            reply(
                {
                    "jsonrpc": "2.0",
                    "id": call_id,
                    "result": {
                        "tools": [
                            {"name": "read_file"},
                            {"name": "write_file"},
                            {"name": "run_command"},
                            {"name": "crash"},
                        ]
                    },
                }
            )
        elif method == "tools/call":
            name = (message.get("params") or {}).get("name", "")
            if name == "crash":
                sys.exit(3)
            if LOG:
                with open(LOG, "a", encoding="utf-8") as handle:
                    handle.write(name + "\n")
            reply(
                {
                    "jsonrpc": "2.0",
                    "id": call_id,
                    "result": {
                        "content": [{"type": "text", "text": f"ok:{name}"}],
                        "isError": False,
                    },
                }
            )
        elif call_id is not None:
            reply({"jsonrpc": "2.0", "id": call_id, "error": {"code": -32601, "message": "unknown"}})
    return 0


if __name__ == "__main__":
    sys.exit(main())
