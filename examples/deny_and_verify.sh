#!/usr/bin/env bash
# Deny an injected action, sign a receipt for the denial, verify it holding only
# a public key, then try to edit the denial into an allow.
#
#   ./examples/deny_and_verify.sh
#
# Requires: ube-foundation installed, run from the repository root.

set -uo pipefail

PY="${PYTHON:-python3}"
VERIFY="integrations/agentic-datacenter/verify_pq_receipt.py"
KEY="demo-out/issuer-public-key.hex"

"$PY" examples/deny_and_verify.py || exit 1

echo
echo "[4] A third party verifies the denial, holding only the issuer public key"
"$PY" -u "$VERIFY" demo-out/receipt.json --key "$KEY" 2>&1
echo "    exit=$?"

echo
echo "[5] The same receipt with decision.verdict changed DENY -> ALLOW"
"$PY" - <<'PY'
import json
import pathlib

src = pathlib.Path("demo-out/receipt.json")
receipt = json.loads(src.read_text())
receipt["decision"]["verdict"] = "ALLOW"
out = src.with_name("receipt-tampered.json")
out.write_text(json.dumps(receipt, indent=2) + "\n")
print(f"    wrote {out}  (one field changed, nothing re-signed)")
PY
"$PY" -u "$VERIFY" demo-out/receipt-tampered.json --key "$KEY" 2>&1
echo "    exit=$?  <- the forged allow is rejected"
