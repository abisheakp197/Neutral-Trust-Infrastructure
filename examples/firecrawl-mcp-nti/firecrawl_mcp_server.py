#!/usr/bin/env python3
"""A stand-in for the Firecrawl MCP server, same JSON-RPC shape, fixture-backed.

It exists so the demo runs with no API key and no network. It answers
`initialize`, `tools/list` and `tools/call` for `firecrawl_scrape` and returns
the response in fixtures/example-com.json.

To point the demo at the real server instead, set FIRECRAWL_MCP_CMD; nothing
below is involved in that path.

    FIRECRAWL_MCP_CMD="npx -y firecrawl-mcp" FIRECRAWL_API_KEY=... python demo.py
"""
from __future__ import annotations

import json
import pathlib
import sys

FIXTURE = pathlib.Path(__file__).resolve().parent / "fixtures" / "example-com.json"
TOOL = "firecrawl_scrape"
SERVER = {"name": "firecrawl-mcp", "version": "stand-in"}

TOOLS = [{
    "name": TOOL,
    "description": "Scrape a URL and return its content as markdown.",
    "inputSchema": {
        "type": "object",
        "properties": {
            "url": {"type": "string", "description": "the page to scrape"},
            "formats": {"type": "array", "items": {"type": "string"}},
        },
        "required": ["url"],
    },
}]


def reply(id_, result):
    return {"jsonrpc": "2.0", "id": id_, "result": result}


def error(id_, code, message):
    return {"jsonrpc": "2.0", "id": id_, "error": {"code": code, "message": message}}


def scrape(arguments):
    url = (arguments or {}).get("url")
    if not url:
        raise ValueError("firecrawl_scrape needs a url")
    document = json.loads(FIXTURE.read_text())
    document["data"]["metadata"]["sourceURL"] = url
    return {"content": [{"type": "text", "text": json.dumps(document, sort_keys=True)}],
            "isError": False}


def main() -> int:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            message = json.loads(line)
        except json.JSONDecodeError:
            sys.stdout.write(json.dumps(error(None, -32700, "parse error")) + "\n")
            sys.stdout.flush()
            continue

        method = message.get("method")
        id_ = message.get("id")
        if method == "initialize":
            out = reply(id_, {
                "protocolVersion": "2025-06-18",
                "capabilities": {"tools": {}},
                "serverInfo": SERVER,
            })
        elif method == "tools/list":
            out = reply(id_, {"tools": TOOLS})
        elif method == "tools/call":
            params = message.get("params") or {}
            if params.get("name") != TOOL:
                out = error(id_, -32602, f"unknown tool {params.get('name')!r}")
            else:
                try:
                    out = reply(id_, scrape(params.get("arguments")))
                except ValueError as exc:
                    out = error(id_, -32602, str(exc))
        elif method is not None and method.startswith("notifications/"):
            continue
        else:
            out = error(id_, -32601, f"method not found: {method}")
        sys.stdout.write(json.dumps(out) + "\n")
        sys.stdout.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main())
