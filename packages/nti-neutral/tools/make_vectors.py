"""Regenerate interop/neutral-vectors. Deterministic: fixed seeds, no clock."""

from __future__ import annotations

import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
PACKAGE = os.path.dirname(HERE)
REPO = os.path.dirname(os.path.dirname(PACKAGE))
sys.path.insert(0, PACKAGE)

from nti_neutral import ed25519  # noqa: E402
from nti_neutral.adapters import hmac_chain, jcs_ed25519, sorted_json  # noqa: E402

OUT = os.path.join(REPO, "interop", "neutral-vectors")
SEED = bytes.fromhex("11" * 32)
OTHER_SEED = bytes.fromhex("22" * 32)
HMAC_KEY = bytes.fromhex("ab" * 32)


def write(name, document):
    path = os.path.join(OUT, name)
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(document, handle, indent=2, sort_keys=True)
        handle.write("\n")


def envelope(payload, seed=SEED, key_id="issuer-1", canonicaliser=None):
    canonicaliser = canonicaliser or sorted_json.canonical_bytes
    return {
        "sig_alg": "Ed25519",
        "key_id": key_id,
        "payload": payload,
        "signature": ed25519.sign(seed, canonicaliser(payload)).hex(),
    }


def main():
    os.makedirs(OUT, exist_ok=True)
    keys = {"issuer-1": ed25519.public_key(SEED).hex(), "issuer-2": ed25519.public_key(OTHER_SEED).hex()}
    payload = {"tool": "read_file", "decision": "Allow", "path": "/srv/data/a.txt", "at": 1767225600}

    write("jcs-ed25519-accept.json", {
        "format": sorted_json.LEGACY_FORMAT,
        "name": "jcs-ed25519-accept",
        "expect": "accept",
        "why": "the signature covers the canonical payload and the key is known",
        "document": envelope(payload),
        "context": {"keys": keys},
    })
    tampered = envelope(payload)
    tampered["payload"]["decision"] = "Deny"
    write("jcs-ed25519-tampered.json", {
        "format": sorted_json.LEGACY_FORMAT,
        "name": "jcs-ed25519-tampered",
        "expect": "reject",
        "why": "the decision was edited after signing",
        "document": tampered,
        "context": {"keys": keys},
    })
    unknown_key = envelope(payload)
    unknown_key["key_id"] = "issuer-9"
    write("jcs-ed25519-unknown-key.json", {
        "format": sorted_json.LEGACY_FORMAT,
        "name": "jcs-ed25519-unknown-key",
        "expect": "undecidable",
        "why": "no key for the named issuer, so no answer can be given",
        "document": unknown_key,
        "context": {"keys": keys},
    })
    wrong_key = envelope(payload, seed=OTHER_SEED, key_id="issuer-1")
    write("jcs-ed25519-wrong-key.json", {
        "format": sorted_json.LEGACY_FORMAT,
        "name": "jcs-ed25519-wrong-key",
        "expect": "reject",
        "why": "signed by a different key than the one named",
        "document": wrong_key,
        "context": {"keys": keys},
    })

    # The format under the name that describes it, with the same bytes.
    write("sorted-json-ed25519-accept.json", {
        "format": sorted_json.FORMAT,
        "name": "sorted-json-ed25519-accept",
        "expect": "accept",
        "why": "the same envelope as the legacy vectors, under the name that says which "
               "canonical form it uses",
        "document": envelope(payload),
        "context": {"keys": keys},
    })

    # RFC 8785, which is a different format and not a rename.
    try:
        from nti_conformance import jcs
    except ImportError:
        print("nti-conformance is not installed: RFC 8785 vectors were not written")
    else:
        # `2.0` is where the two forms part company: JCS writes 2, sorted-json
        # writes 2.0, and a signature over one is not a signature over the other.
        float_payload = {"amount": 2.0, "tool": "read_file", "decision": "Allow"}
        write("rfc8785-ed25519-accept.json", {
            "format": jcs_ed25519.FORMAT,
            "name": "rfc8785-ed25519-accept",
            "expect": "accept",
            "why": "signed over RFC 8785 bytes, including a float the other form writes differently",
            "document": envelope(float_payload, canonicaliser=jcs.canonicalize),
            "context": {"keys": keys},
        })
        edited = envelope(float_payload, canonicaliser=jcs.canonicalize)
        edited["payload"]["amount"] = 3.0
        write("rfc8785-ed25519-tampered.json", {
            "format": jcs_ed25519.FORMAT,
            "name": "rfc8785-ed25519-tampered",
            "expect": "reject",
            "why": "the amount was edited after signing",
            "document": edited,
            "context": {"keys": keys},
        })
        write("sorted-json-ed25519-signed-with-jcs-bytes.json", {
            "format": sorted_json.FORMAT,
            "name": "sorted-json-ed25519-signed-with-jcs-bytes",
            "expect": "reject",
            "why": "the signature covers RFC 8785 bytes and this format verifies sorted-key bytes: "
                   "the same document, two canonical forms, two different messages",
            "document": envelope(float_payload, canonicaliser=jcs.canonicalize),
            "context": {"keys": keys},
        })
        write("rfc8785-ed25519-signed-with-sorted-json-bytes.json", {
            "format": jcs_ed25519.FORMAT,
            "name": "rfc8785-ed25519-signed-with-sorted-json-bytes",
            "expect": "reject",
            "why": "the mirror of the previous case: an RFC 8785 verifier does not accept bytes "
                   "that were canonicalised some other way",
            "document": envelope(float_payload),
            "context": {"keys": keys},
        })

    records = [
        {"tool": "read_file", "path": "/srv/data/a.txt", "decision": "Allow"},
        {"tool": "write_file", "path": "/srv/data/b.txt", "decision": "Deny"},
        {"tool": "read_file", "path": "/srv/data/c.txt", "decision": "Allow"},
    ]
    chain = hmac_chain.build_chain(records, HMAC_KEY)
    write("hmac-chain-accept.json", {
        "format": hmac_chain.FORMAT,
        "name": "hmac-chain-accept",
        "expect": "accept",
        "why": "three records, each chained to the last and signed",
        "document": {"records": chain},
        "context": {"hmac_key": HMAC_KEY.hex()},
    })
    broken = json.loads(json.dumps(chain))
    broken[1]["decision"] = "Allow"
    write("hmac-chain-edited.json", {
        "format": hmac_chain.FORMAT,
        "name": "hmac-chain-edited",
        "expect": "reject",
        "why": "a decision was edited and disowned its own hash",
        "document": {"records": broken},
        "context": {"hmac_key": HMAC_KEY.hex()},
    })
    removed = json.loads(json.dumps(chain))
    del removed[1]
    write("hmac-chain-removed.json", {
        "format": hmac_chain.FORMAT,
        "name": "hmac-chain-removed",
        "expect": "reject",
        "why": "a record was deleted, so the third no longer chains to the first",
        "document": {"records": removed},
        "context": {"hmac_key": HMAC_KEY.hex()},
    })
    write("hmac-chain-wrong-key.json", {
        "format": hmac_chain.FORMAT,
        "name": "hmac-chain-wrong-key",
        "expect": "reject",
        "why": "the chain is intact but not signed with this key",
        "document": {"records": chain},
        "context": {"hmac_key": "cd" * 32},
    })

    fixtures = os.path.join(REPO, "packages", "nti-conformance", "tests", "fixtures")
    with open(os.path.join(fixtures, "WIMSE-EX-01-execution-observed.json"), encoding="utf-8") as handle:
        receipt = json.load(handle)
    with open(os.path.join(fixtures, "WIMSE-EX-01.pub"), encoding="utf-8") as handle:
        public_key = handle.read().strip()
    write("nti-accept.json", {
        "format": "nti-wimse-receipt",
        "name": "nti-accept",
        "expect": "accept",
        "why": "the repository's own WIMSE example receipt",
        "receipt": receipt,
        "public_key": public_key,
    })
    flipped = json.loads(json.dumps(receipt))
    flipped["decision"] = "Deny" if flipped["decision"] != "Deny" else "Allow"
    write("nti-tampered.json", {
        "format": "nti-wimse-receipt",
        "name": "nti-tampered",
        "expect": "reject",
        "why": "the decision was flipped after signing, so the signature no longer covers the body",
        "receipt": flipped,
        "public_key": public_key,
    })
    print(f"wrote {len(os.listdir(OUT))} vectors to {OUT}")


if __name__ == "__main__":
    main()
