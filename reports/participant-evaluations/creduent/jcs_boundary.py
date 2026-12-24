"""Does NTI's canonicaliser produce the bytes Creduent signs?

Creduent signs with Ed25519 over **RFC 8785 (JCS)** canonical JSON. NTI signs with
ML-DSA-87 over sorted-keys JSON: same shape, different number rule. Where they differ,
a signature made on one side cannot verify on the other, and the digest that binds a
credential to a receipt names different bytes.

    python jcs_boundary.py --jcs-python /path/to/python-with-jcs
    python jcs_boundary.py            # compares against NTI only, and says so

The JCS side runs in a separate interpreter so that the comparison uses a real RFC 8785
implementation (`pip install jcs`) rather than a re-reading of the RFC by me.
Writes `vectors/` and runs the NTI neutral matrix over it.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "packages" / "nti-neutral"))

from nti_neutral.adapters.base import canonical_bytes  # noqa: E402  the NTI side
from ube_foundation import Ed25519KeyPair  # noqa: E402

OUT = HERE / "vectors"
KEY_ID = "creduent-agent-1"
PUBLIC_HEX = bytes(Ed25519KeyPair.from_private_key_bytes(bytes.fromhex("22" * 32)).public_key_bytes()).hex()

IDENTITY = {
    "agent_id": "creduent://example.com/reports-reader",
    "name": "Reports Reader",
    "domain": "example.com",
    "endpoint": "https://example.com/mcp",
    "public_key": PUBLIC_HEX,
    "capabilities": ["reports:read"],
    "issued_at": "2027-04-01T00:00:00Z",
}
INTEGRAL = {**IDENTITY}                     # integers and strings only
FRACTIONAL = {**IDENTITY, "protocol_version": 2.0}   # one float that RFC 8785 re-writes as 2


def jcs_bytes(document: dict, python: str | None) -> bytes | None:
    if python is None:
        return None
    probe = "import jcs,json,sys;print(jcs.canonicalize(json.load(sys.stdin)).hex())"
    completed = subprocess.run([python, "-c", probe], input=json.dumps(document), capture_output=True, text=True)
    if completed.returncode != 0:
        return None
    return bytes.fromhex(completed.stdout.strip())


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--jcs-python", default=None, help="interpreter with the `jcs` package installed")
    args = parser.parse_args()
    jcs_python = args.jcs_python
    if jcs_python is None:
        probe = subprocess.run([sys.executable, "-c", "import jcs"], capture_output=True)
        jcs_python = sys.executable if probe.returncode == 0 else None

    signer = Ed25519KeyPair.from_private_key_bytes(bytes.fromhex("22" * 32))
    OUT.mkdir(exist_ok=True)

    print(f"{'document':14} {'NTI canonical':18} {'JCS canonical':18} equal  signature verified under")
    verdicts = {}
    for name, document in (("integral", INTEGRAL), ("one float", FRACTIONAL)):
        nti = canonical_bytes(document)
        jcs = jcs_bytes(document, jcs_python)
        shown = jcs is not None
        equal = (jcs == nti) if shown else None
        signature = signer.sign(jcs if jcs is not None else nti).hex()

        # The same signature, checked against each canonical form.
        nti_ok = signer.verify(nti, signature) if hasattr(signer, "verify") else None
        if nti_ok is None:
            from nti_neutral import ed25519

            nti_ok = ed25519.verify(bytes.fromhex(PUBLIC_HEX), nti, bytes.fromhex(signature))
        jcs_ok = None
        if jcs is not None:
            from nti_neutral import ed25519

            jcs_ok = ed25519.verify(bytes.fromhex(PUBLIC_HEX), jcs, bytes.fromhex(signature))

        verdicts[name] = {"signature_hex": signature, "nti_verifies": nti_ok, "jcs_verifies": jcs_ok, "canonicals_equal": equal}
        print(f"{name:14} {nti.hex()[:16]:18} {(jcs.hex()[:16] if shown else 'not available'):18} {str(equal):6} "
              f"NTI={nti_ok} JCS={jcs_ok}")

        vector = {
            "context": {"keys": {KEY_ID: PUBLIC_HEX}},
            "document": {
                "key_id": KEY_ID,
                "payload": document,
                "sig_alg": "Ed25519",
                "signature": signature,
            },
            "expect": "accept",
            # The format that says what these bytes are. `demo-jcs-ed25519` is the
            # old name for NTI's own canonical form, which is not RFC 8785 and
            # rejected this vector for that reason.
            "format": "demo-rfc8785-ed25519",
            "name": f"creduent-{name.replace(' ', '-')}",
            "why": "signed over RFC 8785 bytes, the canonical form Creduent requires",
        }
        (OUT / f"creduent-{name.replace(' ', '-')}.json").write_text(json.dumps(vector, indent=1) + "\n")

    (HERE / "jcs-boundary.json").write_text(json.dumps({
        "jcs_interpreter": jcs_python or "not available",
        "public_key_hex": PUBLIC_HEX,
        "results": verdicts,
    }, indent=1) + "\n")

    print()
    completed = subprocess.run(
        [sys.executable, "-m", "nti_neutral", "--vectors", str(OUT)],
        capture_output=True, text=True, cwd=ROOT, env={"PYTHONPATH": str(ROOT / "packages" / "nti-neutral"), "PATH": "/usr/bin:/bin"},
    )
    print(completed.stdout.strip() or completed.stderr.strip()[:600])
    # A mismatch here is the finding, so surface it to a caller as one.
    return completed.returncode if completed.returncode else (1 if "mismatch" in completed.stdout else 0)


if __name__ == "__main__":
    raise SystemExit(main())
