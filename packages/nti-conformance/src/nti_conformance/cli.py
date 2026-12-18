"""Command line entry point: verify a signature with an independent implementation."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

from dilithium_py.ml_dsa import ML_DSA_44, ML_DSA_65, ML_DSA_87

# name -> (implementation, public key bytes, signature bytes) per FIPS 204
ALGS = {
    "ML-DSA-87": (ML_DSA_87, 2592, 4627),
    "ML-DSA-65": (ML_DSA_65, 1952, 3309),
    "ML-DSA-44": (ML_DSA_44, 1312, 2420),
}

V4 = "nti.receipt.pq/4"
V3_SCHEMAS = ("nti.receipt.pq/2", "nti.receipt.pq/3")
PROFILE_WIMSE = "nti.wimse.interop/1"

LEAF_PREFIX = "nti-s5-leaf-v1:"
NODE_PREFIX = "nti-s5-node-v1:"

PASS, FAIL, INCONCLUSIVE = "PASS", "FAIL", "INCONCLUSIVE"

EXIT_VERIFIED = 0
EXIT_REJECTED = 1
EXIT_INCONCLUSIVE = 2
# A usage error must not share an exit code with INCONCLUSIVE. A caller has to
# be able to tell "the evidence is inconclusive" from "I called it wrong", and
# a CI gate that treats both as the same number will one day treat a malformed
# invocation as a finding. 64 is EX_USAGE.
EXIT_USAGE = 64

V4_ACTION_KEYS = ("actor", "capability_id", "capability_token_ref", "payload_hash", "signer_id")
V4_STATUS_KEYS = (
    "reported_mode",
    "reason_code",
    "source_id",
    "response_digest",
    "revoked_at",
    "recorded_at",
)

# The WIMSE projection moves signer_id to the top level, where the actor cannot
# overwrite it, and replaces observed_status with receiver_observation.
WIMSE_TOP_LEVEL_KEYS = (
    "receipt_id",
    "issued_at",
    "action",
    "decision",
    "merkle_root",
    "signer_id",
    "receiver_observation",
)
WIMSE_OBSERVATION_KEYS = (
    "attempt_id",
    "log_id",
    "source_id",
    "response_digest",
    "recorded_at",
    "observed_through",
    "revoked_at",
    "arrivals",
    "submission_sealed",
)


def _read(value: str, what: str) -> bytes:
    """Accept a path, a hex string, or '-' for stdin."""
    if value == "-":
        return sys.stdin.buffer.read()
    path = Path(value)
    if path.exists() and path.is_file():
        return path.read_bytes()
    try:
        return bytes.fromhex(value.strip())
    except ValueError:
        raise SystemExit(f"{what}: neither a readable file nor a hex string")


def _read_key(value: str) -> bytes:
    """A public key is usually a file of hex text; decode that, keep binary as is."""
    path = Path(value)
    if value != "-" and path.exists() and path.is_file():
        raw = path.read_bytes()
        try:
            return bytes.fromhex(raw.strip().decode("ascii"))
        except (UnicodeDecodeError, ValueError):
            return raw
    return _read(value, "public key")


def canonical_bytes(value) -> bytes:
    """UTF-8 JSON with sorted keys and no whitespace: what gets signed."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def merkle_root(leaves: list[str]) -> str:
    """RFC 6962 shape with this project's domain prefixes."""
    level = [hashlib.sha256(LEAF_PREFIX.encode() + bytes.fromhex(leaf)).digest() for leaf in leaves]
    while len(level) > 1:
        nxt = [
            hashlib.sha256(NODE_PREFIX.encode() + level[i] + level[i + 1]).digest()
            for i in range(0, len(level) - 1, 2)
        ]
        if len(level) % 2:
            nxt.append(level[-1])
        level = nxt
    return level[0].hex()


def v4_leaves(receipt: dict) -> list[str]:
    """The four digests a /4 root commits to, all recomputed from the receipt."""
    return [
        sha256_hex(canonical_bytes(receipt["action"])),
        sha256_hex(canonical_bytes({"decision": receipt["decision"]})),
        sha256_hex(canonical_bytes(receipt["observed_status"])),
        sha256_hex(
            canonical_bytes({"receipt_id": receipt["receipt_id"], "issued_at": receipt["issued_at"]})
        ),
    ]


def wimse_leaves(receipt: dict) -> list[str]:
    """The same four slots, with receiver_observation where observed_status sits.

    Identical content under a different name is not identical content. A leaf
    built from the wrong member changes the root, so the name has to be read
    rather than guessed.
    """
    return [
        sha256_hex(canonical_bytes(receipt["action"])),
        sha256_hex(canonical_bytes({"decision": receipt["decision"]})),
        sha256_hex(canonical_bytes(receipt["receiver_observation"])),
        sha256_hex(
            canonical_bytes({"receipt_id": receipt["receipt_id"], "issued_at": receipt["issued_at"]})
        ),
    ]


def _signature_ok(alg: str, pk: bytes, sig_hex: str, body: bytes) -> bool:
    if alg not in ALGS:
        return False
    try:
        return bool(ALGS[alg][0].verify(pk, body, bytes.fromhex(sig_hex)))
    except Exception:
        return False


def operator_binding(receipt: dict) -> dict:
    """Who signed, and whether that is the operator the actor names.

    The actor is a URI of the form scheme:id@operator, which is the only way a
    receipt states which operator an agent ran under. When the actor does not
    carry an operator, the comparison cannot be made and the answer is None
    rather than a guess.
    """
    action = receipt.get("action") or {}
    actor = action.get("actor") or ""
    # The WIMSE projection puts signer_id at the top level so the actor cannot
    # carry its own answer; the base shape keeps it inside action.
    signer = action.get("signer_id") or receipt.get("signer_id")
    actor_operator = actor.rsplit("@", 1)[1] if "@" in actor else None
    same = None
    if actor_operator is not None and signer is not None:
        same = actor_operator == signer
    return {"actor": actor, "actor_operator": actor_operator, "signer_id": signer, "same_operator": same}


def _out_of_scope(declared, receipt: dict, requested: str | None = None) -> str:
    """Say which rule set the receipt belongs to, and why this one does not apply."""
    target = requested or PROFILE_WIMSE
    if declared is None and "observed_status" in receipt:
        return (
            "base nti.receipt.pq/4 receipt: no profile discriminator, carries observed_status. "
            f"Out of scope for profile {target}; adjudicate it under the observed_status rules."
        )
    if declared is None:
        return (
            "no profile discriminator: the receipt does not say which rule set applies, "
            "and this verifier does not guess from field names"
        )
    return f"unrecognised profile {declared!r}: refusing to fall back to base rules"


def _check_wimse_projection(receipt: dict, pk: bytes) -> tuple[list[str], list[str]]:
    """Verify a receipt that declares profile nti.wimse.interop/1.

    The verdict is the arrival verdict, not the decision. A receipt can carry
    decision Allow and still fail the arrival question, and this function must
    report both without letting either answer stand in for the other.
    """
    sig_block = receipt.get("signature") or {}
    alg = sig_block.get("alg")
    sig_hex = sig_block.get("value") or ""

    if alg not in ALGS:
        return [], [f"algorithm {alg!r} is not one this tool can check"]

    missing = [key for key in WIMSE_TOP_LEVEL_KEYS if key not in receipt]
    if missing:
        return [], [f"receipt is missing {', '.join(missing)}"]

    observation = receipt["receiver_observation"]
    if not isinstance(observation, dict):
        return [], ["receiver_observation is not an object"]
    absent = [key for key in WIMSE_OBSERVATION_KEYS if key not in observation]
    if absent:
        return [], [f"receiver_observation is missing {', '.join(absent)}"]

    arrivals = observation["arrivals"]
    sealed = observation["submission_sealed"]
    if not isinstance(arrivals, int) or isinstance(arrivals, bool) or arrivals < 0:
        return [], [f"arrivals is {arrivals!r}, expected a non-negative integer"]
    if not isinstance(sealed, bool):
        return [], [f"submission_sealed is {sealed!r}, expected a boolean"]
    if receipt["decision"] not in ("Allow", "Deny"):
        return [], [f"decision is {receipt['decision']!r}, expected Allow or Deny"]
    if not isinstance(receipt["action"], dict):
        return [], ["action is not an object"]

    body = canonical_bytes({key: value for key, value in receipt.items() if key != "signature"})
    failures = []
    expected = merkle_root(wimse_leaves(receipt))
    if receipt["merkle_root"] != expected:
        failures.append(f"merkle root is {receipt['merkle_root']}, recomputed {expected}")
    if not _signature_ok(alg, pk, sig_hex, body):
        failures.append(f"{alg} signature does not verify over the receipt body")
    if failures:
        return failures, []

    if arrivals > 0:
        return [], []
    if sealed:
        return ["zero arrivals over a sealed submission: non-arrival is established"], []
    return [], [
        "zero arrivals but the submission is not sealed: the observation covers only up to "
        f"{observation.get('observed_through')}, so non-arrival is not established"
    ]


def check_receipt(
    receipt: dict, pk: bytes, profile: str | None = None
) -> tuple[list[str], list[str]]:
    """Return (failures, undecidable). A failure means the evidence is false.

    Dispatch is on the profile discriminator, never on field names. A receipt
    that declares no profile and carries observed_status is a base /4 receipt
    and is verified under those rules; asked for as a WIMSE projection it is out
    of scope, which is an INCONCLUSIVE answer and not an error.
    """
    declared = receipt.get("profile")

    if profile == V4 and declared is None:
        return _check_base(receipt, pk)
    if profile and profile != declared:
        return [], [_out_of_scope(declared, receipt, profile)]
    if declared == PROFILE_WIMSE:
        return _check_wimse_projection(receipt, pk)
    if declared is not None:
        return [], [_out_of_scope(declared, receipt, profile)]
    return _check_base(receipt, pk)


def _check_base(receipt: dict, pk: bytes) -> tuple[list[str], list[str]]:
    """Verify a receipt with no profile discriminator, by schema."""
    schema = receipt.get("schema")
    sig_block = receipt.get("signature") or {}
    alg = sig_block.get("alg")
    sig_hex = sig_block.get("value") or ""

    if alg not in ALGS:
        return [], [f"algorithm {alg!r} is not one this tool can check"]

    body = canonical_bytes({key: value for key, value in receipt.items() if key != "signature"})

    if schema == V4:
        missing = [
            key
            for key in ("receipt_id", "issued_at", "action", "decision", "observed_status", "merkle_root")
            if key not in receipt
        ]
        if missing:
            return [], [f"receipt is missing {', '.join(missing)}"]
        if not isinstance(receipt["action"], dict) or not isinstance(receipt["observed_status"], dict):
            return [], ["action or observed_status is not an object"]
        if "diagnostics" in receipt and not isinstance(receipt["diagnostics"], dict):
            return [], ["diagnostics is present but is not an object"]
        absent = [key for key in V4_ACTION_KEYS if not receipt["action"].get(key)]
        if absent:
            return [], [f"action is missing {', '.join(absent)}"]
        absent = [key for key in V4_STATUS_KEYS if key not in receipt["observed_status"]]
        if absent:
            return [], [f"observed_status is missing {', '.join(absent)}"]
        if receipt["decision"] not in ("Allow", "Deny"):
            return [], [f"decision is {receipt['decision']!r}, expected Allow or Deny"]

        failures = []
        expected = merkle_root(v4_leaves(receipt))
        if receipt["merkle_root"] != expected:
            failures.append(f"merkle root is {receipt['merkle_root']}, recomputed {expected}")
        if not _signature_ok(alg, pk, sig_hex, body):
            failures.append(f"{alg} signature does not verify over the receipt body")
        return failures, []

    if schema in V3_SCHEMAS:
        leaves = receipt.get("leaves")
        if not isinstance(leaves, list) or not leaves:
            return [], ["receipt carries no leaves"]
        domain = receipt.get("merkle_domain") or {}
        if domain.get("leaf_prefix") != LEAF_PREFIX or domain.get("node_prefix") != NODE_PREFIX:
            return [], ["merkle_domain does not name this project's prefixes"]
        failures = []
        expected = merkle_root(leaves)
        if receipt.get("merkle_root") != expected:
            failures.append(f"merkle root is {receipt.get('merkle_root')}, recomputed {expected}")
        if not _signature_ok(alg, pk, sig_hex, body):
            failures.append(f"{alg} signature does not verify over the receipt body")
        return failures, []

    return [], [f"schema {schema!r} is not one this tool implements"]


EXIT_FOR = {PASS: EXIT_VERIFIED, FAIL: EXIT_REJECTED, INCONCLUSIVE: EXIT_INCONCLUSIVE}


def verdict(failures: list[str], undecidable: list[str]) -> str:
    """Inconclusive outranks a failure: an unknown is not a finding."""
    if undecidable:
        return INCONCLUSIVE
    if failures:
        return FAIL
    return PASS


def report(schema, decision, failures, undecidable, as_json, binding=None, profile=None) -> int:
    evidence = verdict(failures, undecidable)
    if as_json:
        payload = {
            "schema": schema,
            "profile": profile,
            "decision": decision,
            "evidence_verdict": evidence,
            "failures": failures,
            "undecidable": undecidable,
        }
        if binding is not None:
            payload["operator_binding"] = binding
        print(json.dumps(payload))
    else:
        head = f"{evidence}: {profile or schema}"
        if decision:
            head += f" decision={decision}"
        print(head)
        for item in failures:
            print(f"  FAIL {item}")
        for item in undecidable:
            print(f"  ?    {item}")
        if binding is not None and binding.get("signer_id"):
            same = binding.get("same_operator")
            relation = {True: "same operator as actor", False: "different operator from actor", None: "actor names no operator"}[same]
            print(f"  signer {binding['signer_id']} ({relation})")
    return EXIT_FOR[evidence]


def _diagnose(alg: str, pk: bytes, sig: bytes, ok: bool) -> str:
    _, pk_len, sig_len = ALGS[alg]
    if ok:
        return f"verified by an independent {alg} implementation"
    if len(pk) == pk_len and len(sig) == sig_len:
        return (
            f"rejected: sizes match {alg} ({len(pk)}/{len(sig)}) but the signature does not "
            "verify. Either the message was altered, or the signer used a pre-standardisation "
            "Dilithium implementation that produces identical sizes. A name is not an algorithm."
        )
    return (
        f"rejected: key {len(pk)} B / signature {len(sig)} B do not match {alg} "
        f"({pk_len}/{sig_len})"
    )


class _Parser(argparse.ArgumentParser):
    """argparse exits 2 on a usage error, and 2 is INCONCLUSIVE here."""

    def error(self, message: str) -> None:
        self.print_usage(sys.stderr)
        print(f"{self.prog}: error: {message}", file=sys.stderr)
        raise SystemExit(EXIT_USAGE)


def main(argv: list[str] | None = None) -> int:
    parser = _Parser(
        prog="nti-conformance",
        description="Verify an ML-DSA signature, or an NTI receipt, with an implementation the signer did not write.",
    )
    parser.add_argument("--alg", default="ML-DSA-87", help="ML-DSA-87 (default), ML-DSA-65, ML-DSA-44")
    parser.add_argument("--public-key", required=True, help="public key: file path, hex, or -")
    parser.add_argument("--signature", help="signature: file path, hex, or -")
    parser.add_argument("--message", help="message: file path, hex, or -")
    parser.add_argument("--receipt", help="an NTI receipt JSON file; the signature is taken from it")
    parser.add_argument(
        "--pair",
        nargs=2,
        metavar=("A", "B"),
        help="two receipts sharing a receiver log; the exit code follows the more severe verdict",
    )
    parser.add_argument(
        "--profile",
        help=f"force a rule set ({PROFILE_WIMSE} or {V4}); by default the receipt's own profile decides",
    )
    parser.add_argument("--json", action="store_true", dest="as_json", help="machine-readable output")
    args = parser.parse_args(argv)

    if args.receipt and args.pair:
        parser.error("give --receipt or --pair, not both")
    if args.receipt or args.pair:
        if args.message or args.signature:
            parser.error("--receipt and --pair take the signature from the file; drop --signature and --message")
    else:
        if not args.signature:
            parser.error("--signature is required unless --receipt or --pair is given")
        if not args.message:
            parser.error("--message is required with --signature")

    pk = _read_key(args.public_key)

    if args.receipt or args.pair:
        paths = args.pair or [args.receipt]
        try:
            receipts = [json.loads(Path(path).read_text(encoding="utf-8")) for path in paths]
        except (OSError, json.JSONDecodeError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return EXIT_USAGE

        results = []
        for receipt in receipts:
            failures, undecidable = check_receipt(receipt, pk, args.profile)
            results.append(
                {
                    "receipt": receipt,
                    "failures": failures,
                    "undecidable": undecidable,
                    "verdict": verdict(failures, undecidable),
                }
            )

        if args.pair:
            a, b = results
            log_a = (a["receipt"].get("receiver_observation") or {}).get("log_id")
            log_b = (b["receipt"].get("receiver_observation") or {}).get("log_id")
            same_log = log_a is not None and log_a == log_b
            contrast = {
                "A": a["verdict"],
                "B": b["verdict"],
                "distinguished": a["verdict"] != b["verdict"],
            }
            if args.as_json:
                print(
                    json.dumps(
                        {
                            "shared_log_id": log_a if same_log else None,
                            "log_matches": same_log,
                            "cases": {
                                name: {
                                    "receipt_id": r["receipt"].get("receipt_id"),
                                    "verdict": r["verdict"],
                                    "failures": r["failures"],
                                    "undecidable": r["undecidable"],
                                }
                                for name, r in (("A", a), ("B", b))
                            },
                            "contrast": contrast,
                        },
                        indent=2,
                        sort_keys=True,
                    )
                )
            else:
                print(f"receiver log: {log_a}  (shared: {same_log})")
                for name, r in (("A", a), ("B", b)):
                    print(f"  case {name}: {r['verdict']}")
                    for item in r["failures"]:
                        print(f"    FAIL {item}")
                    for item in r["undecidable"]:
                        print(f"    ?    {item}")
                print(f"  distinguished: {contrast['distinguished']}")
                print(
                    "NOT-AN-AUTHORITY-CLAIM: arrival alone is reported; neither case establishes "
                    "whether the action was permitted."
                )
            if FAIL in (a["verdict"], b["verdict"]):
                return EXIT_REJECTED
            if INCONCLUSIVE in (a["verdict"], b["verdict"]):
                return EXIT_INCONCLUSIVE
            return EXIT_VERIFIED

        r = results[0]
        receipt = r["receipt"]
        binding = (
            operator_binding(receipt)
            if receipt.get("schema") == V4 or receipt.get("profile") == PROFILE_WIMSE
            else None
        )
        return report(
            receipt.get("schema"),
            receipt.get("decision"),
            r["failures"],
            r["undecidable"],
            args.as_json,
            binding,
            profile=receipt.get("profile"),
        )

    if args.alg not in ALGS:
        print(f"unknown algorithm {args.alg!r}; known: {', '.join(ALGS)}", file=sys.stderr)
        return EXIT_USAGE

    sig = _read(args.signature, "signature")
    message = _read(args.message, "message")
    try:
        ok = bool(ALGS[args.alg][0].verify(pk, message, sig))
    except Exception:
        ok = False
    detail = _diagnose(args.alg, pk, sig, ok)
    if args.as_json:
        print(json.dumps({
            "algorithm": args.alg,
            "verified": ok,
            "evidence_verdict": "PASS" if ok else "FAIL",
            "public_key_bytes": len(pk),
            "signature_bytes": len(sig),
            "message_bytes": len(message),
            "detail": detail,
        }))
    else:
        print(("PASS " if ok else "FAIL ") + detail)
    return EXIT_VERIFIED if ok else EXIT_REJECTED


if __name__ == "__main__":
    raise SystemExit(main())
