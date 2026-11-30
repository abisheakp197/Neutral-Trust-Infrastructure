#!/usr/bin/env python3
"""Drive the proxy end to end and print what it decided.

    python demo.py                     # uses the bundled policy and the NTI verify server
    NTI_DOWNSTREAM="npx -y some-server" python demo.py
"""
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
VERIFY = os.path.join(HERE, "..", "nti-verify", "mcp_server.py")

CALLS = [
    ("grant_capability", {"actor": "agent_finance", "capability": "delete_database"}),
    ("authorize_action", {"actor": "agent_finance", "capability": "transfer_funds"}),
    ("authorize_action", {"actor": "agent_finance", "capability": "delete_database"}),
]


def main():
    env = dict(os.environ)
    env.setdefault("NTI_DOWNSTREAM", f"{sys.executable} {os.path.abspath(VERIFY)}")
    default_policy = os.path.join(HERE, "policy.json")
    if not os.path.exists(default_policy):
        default_policy = os.path.join(HERE, "policy.example.json")
    env.setdefault("NTI_POLICY", default_policy)
    env.setdefault("NTI_RECEIPTS", os.path.join(HERE, "receipts.jsonl"))
    env.setdefault("NTI_GRANTS", "agent_finance:transfer_funds")

    proxy = subprocess.Popen(
        [sys.executable, os.path.join(HERE, "proxy.py")],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
    )

    def send(message):
        proxy.stdin.write(json.dumps(message) + "\n")
        proxy.stdin.flush()
        while True:
            reply = json.loads(proxy.stdout.readline())
            if reply.get("id") == message["id"]:
                return reply

    init = send(
        {
            "jsonrpc": "2.0",
            "id": 0,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "nti-demo", "version": "1"},
            },
        }
    )
    proxy.stdin.write(
        json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n"
    )
    proxy.stdin.flush()

    print(f"downstream: {env['NTI_DOWNSTREAM']}")
    print(f"server:     {init['result']['serverInfo']}\n")
    print(f"{'tool':20} {'caller asked for':22} decision")
    print("-" * 78)

    for index, (tool, arguments) in enumerate(CALLS, start=1):
        reply = send(
            {
                "jsonrpc": "2.0",
                "id": index,
                "method": "tools/call",
                "params": {"name": tool, "arguments": arguments},
            }
        )
        result = reply["result"]
        text = result["content"][0]["text"].replace("\n", " ").strip()
        if text.startswith("Denied by NTI"):
            verdict = text
        else:
            verdict = json.loads(text).get("decision", text) + " (server)"
        print(f"{tool:20} {arguments['capability']:22} {verdict}")

    proxy.kill()
    print(f"\nreceipts: {env['NTI_RECEIPTS']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
