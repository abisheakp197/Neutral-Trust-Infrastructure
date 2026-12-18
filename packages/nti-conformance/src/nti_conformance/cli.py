"""Command line entry point: verify a signature with an independent implementation."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from dataclasses import dataclass, field
from datetime import datetime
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

PROFILE_WIMSE_V1 = "nti.wimse.interop/1"
PROFILE_WIMSE_V2 = "nti.wimse.interop/2"
PROFILE_WIMSE = PROFILE_WIMSE_V2
WIMSE_PROFILES = (PROFILE_WIMSE_V1, PROFILE_WIMSE_V2)

LEAF_PREFIX = "nti-s5-leaf-v1:"
NODE_PREFIX = "nti-s5-node-v1:"

PASS, FAIL, INCONCLUSIVE = "PASS", "FAIL", "INCONCLUSIVE"
SEVERITY = {PASS: 0, INCONCLUSIVE: 1, FAIL: 2}

EXIT_VERIFIED = 0
EXIT_REJECTED = 1
EXIT_INCONCLUSIVE = 2
# A usage error must not share an exit code with INCONCLUSIVE. A caller has to
# be able to tell "the evidence is inconclusive" from "I called it wrong", and
# a CI gate that treats both as the same number will one day treat a malformed
# invocation as a finding. 64 is EX_USAGE.
EXIT_USAGE = 64

# How old a status read may be, relative to issued_at, before the authority
# layer stops answering. Zero disables the check.
STATUS_MAX_AGE_SECONDS = 300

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
WIMSE_V1_TOP_LEVEL_KEYS = (
    "receipt_id",
    "issued_at",
    "action",
    "decision",
    "merkle_root",
    "signer_id",
    "receiver_observation",
)
WIMSE_V1_OBSERVATION_KEYS = (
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

# Revision 2 binds the signing key identifier into the Merkle root (slot 5) and
# requires the status read to say which source answered, at which version, with
# which response, and when. The fields that make a receipt checkable at all stay
# in the integrity layer; the fields that make its claim well founded move to
# the authority layer, so a reader can see which layer refused.
WIMSE_V2_TOP_LEVEL_KEYS = WIMSE_V1_TOP_LEVEL_KEYS + ("signing_key_id",)
WIMSE_V2_INTEGRITY_OBSERVATION_KEYS = ("arrivals", "submission_sealed")
WIMSE_V2_AUTHORITY_OBSERVATION_KEYS = WIMSE_V1_OBSERVATION_KEYS + ("source_version",)
WIMSE_V2_PROVENANCE_KEYS = ("source_id", "source_version", "response_digest", "recorded_at")
WIMSE_V2_ACTION_KEYS = ("actor", "capability_id", "capability_token_ref", "payload_hash")


@dataclass
class Checks:
    """Two layers, reported apart, and one answer derived from both.

    A reader has to be able to see whether a refusal came from the bytes (the
    document is not intact) or from the claim (the document is intact and the
    claim does not stand). Collapsing them into one word hides that.
    """

    integrity_failures: list[str] = field(default_factory=list)
    integrity_undecidable: list[str] = field(default_factory=list)
    authority_failures: list[str] = field(default_factory=list)
    authority_undecidable: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    @property
    def integrity(self) -> str:
        return verdict(self.integrity_failures, self.integrity_undecidable)

    @property
    def authority(self) -> str:
        return verdict(self.authority_failures, self.authority_undecidable)

    @property
    def final(self) -> str:
        return combine(self.integrity, self.authority)

    @property
    def failures(self) -> list[str]:
        return self.integrity_failures + self.authority_failures

    @property
    def undecidable(self) -> list[str]:
        return self.integrity_undecidable + self.authority_undecidable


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


def key_id(pk: bytes) -> str:
    """The identifier a receipt carries for a key: sha256 over the public bytes."""
    return "sha256:" + sha256_hex(pk)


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


def wimse_leaves(receipt: dict, profile: str | None = None) -> list[str]:
    """The slots a WIMSE projection root commits to, recomputed from the receipt.

    Identical content under a different name is not identical content. A leaf
    built from the wrong member changes the root, so the name has to be read
    rather than guessed.

    Revision 2 adds a fifth slot for signing_key_id. That identifier names which
    key signed, and a verifier that selects a key by that name is only safe if
    the name is committed by the root: otherwise the name can be re-pointed at
    another key after signing. Revision 1 has no such slot, which is why the two
    revisions must never be checked with each other's recipe.
    """
    profile = profile or receipt.get("profile")
    leaves = [
        sha256_hex(canonical_bytes(receipt["action"])),
        sha256_hex(canonical_bytes({"decision": receipt["decision"]})),
        sha256_hex(canonical_bytes(receipt["receiver_observation"])),
        sha256_hex(
            canonical_bytes({"receipt_id": receipt["receipt_id"], "issued_at": receipt["issued_at"]})
        ),
    ]
    if profile == PROFILE_WIMSE_V2:
        leaves.append(sha256_hex(canonical_bytes({"signing_key_id": receipt["signing_key_id"]})))
    return leaves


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
    if declared in WIMSE_PROFILES:
        return (
            f"receipt declares {declared}, you asked for {target}. The two revisions use different "
            "Merkle recipes, so a receipt is only checked under the revision it names"
        )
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


def _timestamp(value) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None else None


def _check_freshness(recorded_at, issued_at, max_age: int) -> tuple[list[str], list[str]]:
    """Return (failures, undecidable) for the age of a status read.

    A status answer is evidence about an instant. Without a bound on how far
    that instant may sit from the decision, a receipt can present a read from
    last year as if it settled today, and every field still verifies.
    """
    if max_age <= 0:
        return [], []
    recorded = _timestamp(recorded_at)
    issued = _timestamp(issued_at)
    if recorded is None or issued is None:
        return [], ["recorded_at or issued_at is not an RFC 3339 timestamp, so status age is unknown"]
    age = (issued - recorded).total_seconds()
    if age < 0:
        return [], [
            f"status was recorded {abs(int(age))}s after the receipt was issued: the ordering is "
            "impossible, so either a clock or the record is wrong and neither can be told apart"
        ]
    if age > max_age:
        return [], [
            f"status was recorded {int(age)}s before issue, beyond the {max_age}s freshness window: "
            "the answer may have changed since it was read"
        ]
    return [], []


def _check_wimse_v1(receipt: dict, pk: bytes) -> Checks:
    """Revision 1, frozen: same fields, four leaves, no signing_key_id.

    It is kept because its receipts are published interop artifacts with pinned
    roots. It does not require source_version, and that gap is reported as a
    note rather than repaired here, because repairing it would change the rule
    set under receipts that already exist.
    """
    checks = Checks()
    checks.notes.append(
        f"{PROFILE_WIMSE_V1} predates the status-provenance requirement: it carries no "
        f"source_version and no signing_key_id. {PROFILE_WIMSE_V2} requires both"
    )
    sig_block = receipt.get("signature") or {}
    alg = sig_block.get("alg")
    sig_hex = sig_block.get("value") or ""

    if alg not in ALGS:
        checks.integrity_undecidable.append(f"algorithm {alg!r} is not one this tool can check")
        return checks

    missing = [key for key in WIMSE_V1_TOP_LEVEL_KEYS if key not in receipt]
    if missing:
        checks.integrity_undecidable.append(f"receipt is missing {', '.join(missing)}")
        return checks

    observation = receipt["receiver_observation"]
    if not isinstance(observation, dict):
        checks.integrity_undecidable.append("receiver_observation is not an object")
        return checks
    absent = [key for key in WIMSE_V1_OBSERVATION_KEYS if key not in observation]
    if absent:
        checks.integrity_undecidable.append(f"receiver_observation is missing {', '.join(absent)}")
        return checks

    arrivals = observation["arrivals"]
    sealed = observation["submission_sealed"]
    if not isinstance(arrivals, int) or isinstance(arrivals, bool) or arrivals < 0:
        checks.integrity_undecidable.append(f"arrivals is {arrivals!r}, expected a non-negative integer")
        return checks
    if not isinstance(sealed, bool):
        checks.integrity_undecidable.append(f"submission_sealed is {sealed!r}, expected a boolean")
        return checks
    if receipt["decision"] not in ("Allow", "Deny"):
        checks.integrity_undecidable.append(
            f"decision is {receipt['decision']!r}, expected Allow or Deny"
        )
        return checks
    if not isinstance(receipt["action"], dict):
        checks.integrity_undecidable.append("action is not an object")
        return checks

    body = canonical_bytes({key: value for key, value in receipt.items() if key != "signature"})
    expected = merkle_root(wimse_leaves(receipt, PROFILE_WIMSE_V1))
    if receipt["merkle_root"] != expected:
        checks.integrity_failures.append(
            f"merkle root is {receipt['merkle_root']}, recomputed {expected}"
        )
    if not _signature_ok(alg, pk, sig_hex, body):
        checks.integrity_failures.append(f"{alg} signature does not verify over the receipt body")
    if checks.integrity_failures:
        return checks

    if arrivals > 0:
        return checks
    if sealed:
        checks.authority_failures.append(
            "zero arrivals over a sealed submission: non-arrival is established"
        )
        return checks
    checks.authority_undecidable.append(
        "zero arrivals but the submission is not sealed: the observation covers only up to "
        f"{observation.get('observed_through')}, so non-arrival is not established"
    )
    return checks


def _check_wimse_v2(receipt: dict, pk: bytes, max_age: int) -> Checks:
    """Revision 2: the key identifier is root-bound and status provenance is required.

    The verdict is the arrival verdict, not the decision. A receipt can carry
    decision Allow and still fail the arrival question, and this function must
    report both without letting either answer stand in for the other.
    """
    checks = Checks()
    sig_block = receipt.get("signature") or {}
    alg = sig_block.get("alg")
    sig_hex = sig_block.get("value") or ""

    if alg not in ALGS:
        checks.integrity_undecidable.append(f"algorithm {alg!r} is not one this tool can check")
        return checks

    missing = [key for key in WIMSE_V2_TOP_LEVEL_KEYS if key not in receipt]
    if missing:
        checks.integrity_undecidable.append(f"receipt is missing {', '.join(missing)}")
        return checks

    observation = receipt["receiver_observation"]
    if not isinstance(observation, dict):
        checks.integrity_undecidable.append("receiver_observation is not an object")
        return checks
    absent = [key for key in WIMSE_V2_INTEGRITY_OBSERVATION_KEYS if key not in observation]
    if absent:
        checks.integrity_undecidable.append(
            f"receiver_observation is missing {', '.join(absent)}: the arrival claim cannot be read"
        )
        return checks
    if not isinstance(receipt["action"], dict):
        checks.integrity_undecidable.append("action is not an object")
        return checks

    arrivals = observation["arrivals"]
    sealed = observation["submission_sealed"]
    if not isinstance(arrivals, int) or isinstance(arrivals, bool) or arrivals < 0:
        checks.integrity_undecidable.append(f"arrivals is {arrivals!r}, expected a non-negative integer")
        return checks
    if not isinstance(sealed, bool):
        checks.integrity_undecidable.append(f"submission_sealed is {sealed!r}, expected a boolean")
        return checks
    if receipt["decision"] not in ("Allow", "Deny"):
        checks.integrity_undecidable.append(
            f"decision is {receipt['decision']!r}, expected Allow or Deny"
        )
        return checks

    body = canonical_bytes({key: value for key, value in receipt.items() if key != "signature"})
    expected = merkle_root(wimse_leaves(receipt, PROFILE_WIMSE_V2))
    if receipt["merkle_root"] != expected:
        checks.integrity_failures.append(
            f"merkle root is {receipt['merkle_root']}, recomputed {expected}"
        )
    if not _signature_ok(alg, pk, sig_hex, body):
        checks.integrity_failures.append(f"{alg} signature does not verify over the receipt body")
    declared_key = receipt["signing_key_id"]
    actual_key = key_id(pk)
    if declared_key != actual_key:
        checks.integrity_failures.append(
            f"signing_key_id is {declared_key}, but the key supplied is {actual_key}"
        )
    if checks.integrity_failures:
        return checks

    absent = [key for key in WIMSE_V2_AUTHORITY_OBSERVATION_KEYS if key not in observation]
    if absent:
        checks.authority_undecidable.append(
            f"receiver_observation is missing {', '.join(absent)}: status cannot be adjudicated"
        )
    else:
        empty = [key for key in WIMSE_V2_PROVENANCE_KEYS if observation.get(key) in (None, "")]
        if empty:
            checks.authority_undecidable.append(
                f"status provenance is empty: {', '.join(empty)}. A status answer with no digest, "
                "source, version or read time cannot be checked against anything"
            )

    absent = [key for key in WIMSE_V2_ACTION_KEYS if not receipt["action"].get(key)]
    if absent:
        checks.authority_undecidable.append(
            f"action is missing {', '.join(absent)}: the grant this decision rests on is not named"
        )

    failures, undecidable = _check_freshness(
        observation.get("recorded_at"), receipt["issued_at"], max_age
    )
    checks.authority_failures.extend(failures)
    checks.authority_undecidable.extend(undecidable)

    if arrivals > 0:
        return checks
    if sealed:
        checks.authority_failures.append(
            "zero arrivals over a sealed submission: non-arrival is established"
        )
        return checks
    checks.authority_undecidable.append(
        "zero arrivals but the submission is not sealed: the observation covers only up to "
        f"{observation.get('observed_through')}, so non-arrival is not established"
    )
    return checks


def check_receipt(
    receipt: dict,
    pk: bytes,
    profile: str | None = None,
    max_status_age: int = STATUS_MAX_AGE_SECONDS,
) -> Checks:
    """Check a receipt and report the two layers separately.

    Dispatch is on the profile discriminator, never on field names. A receipt
    that declares no profile and carries observed_status is a base /4 receipt
    and is checked under those rules; asked for as a WIMSE projection it is out
    of scope, which is an INCONCLUSIVE answer and not an error.
    """
    declared = receipt.get("profile")

    if profile == V4 and declared is None:
        return _check_base(receipt, pk, max_status_age)
    if profile and profile != declared:
        checks = Checks()
        checks.integrity_undecidable.append(_out_of_scope(declared, receipt, profile))
        return checks
    if declared == PROFILE_WIMSE_V1:
        return _check_wimse_v1(receipt, pk)
    if declared == PROFILE_WIMSE_V2:
        return _check_wimse_v2(receipt, pk, max_status_age)
    if declared is not None:
        checks = Checks()
        checks.integrity_undecidable.append(_out_of_scope(declared, receipt, profile))
        return checks
    return _check_base(receipt, pk, max_status_age)


def _check_base(receipt: dict, pk: bytes, max_age: int = STATUS_MAX_AGE_SECONDS) -> Checks:
    """Check a receipt with no profile discriminator, by schema."""
    checks = Checks()
    schema = receipt.get("schema")
    sig_block = receipt.get("signature") or {}
    alg = sig_block.get("alg")
    sig_hex = sig_block.get("value") or ""

    if alg not in ALGS:
        checks.integrity_undecidable.append(f"algorithm {alg!r} is not one this tool can check")
        return checks

    body = canonical_bytes({key: value for key, value in receipt.items() if key != "signature"})

    if schema == V4:
        missing = [
            key
            for key in ("receipt_id", "issued_at", "action", "decision", "observed_status", "merkle_root")
            if key not in receipt
        ]
        if missing:
            checks.integrity_undecidable.append(f"receipt is missing {', '.join(missing)}")
            return checks
        if not isinstance(receipt["action"], dict) or not isinstance(receipt["observed_status"], dict):
            checks.integrity_undecidable.append("action or observed_status is not an object")
            return checks
        if "diagnostics" in receipt and not isinstance(receipt["diagnostics"], dict):
            checks.integrity_undecidable.append("diagnostics is present but is not an object")
            return checks
        absent = [key for key in V4_ACTION_KEYS if not receipt["action"].get(key)]
        if absent:
            checks.integrity_undecidable.append(f"action is missing {', '.join(absent)}")
            return checks
        absent = [key for key in V4_STATUS_KEYS if key not in receipt["observed_status"]]
        if absent:
            checks.integrity_undecidable.append(f"observed_status is missing {', '.join(absent)}")
            return checks
        if receipt["decision"] not in ("Allow", "Deny"):
            checks.integrity_undecidable.append(
                f"decision is {receipt['decision']!r}, expected Allow or Deny"
            )
            return checks

        expected = merkle_root(v4_leaves(receipt))
        if receipt["merkle_root"] != expected:
            checks.integrity_failures.append(
                f"merkle root is {receipt['merkle_root']}, recomputed {expected}"
            )
        if not _signature_ok(alg, pk, sig_hex, body):
            checks.integrity_failures.append(f"{alg} signature does not verify over the receipt body")
        if checks.integrity_failures:
            return checks

        status = receipt["observed_status"]
        if status.get("reported_mode") == "policy_constant":
            empty = [key for key in ("source_id", "response_digest") if not status.get(key)]
            if empty:
                checks.authority_undecidable.append(
                    f"reported_mode is policy_constant but {', '.join(empty)} is empty: "
                    "a constant answer that names no source cannot be checked"
                )
        if status.get("reason_code") == "revoked" and status.get("revoked_at") is None:
            checks.authority_undecidable.append(
                "reason_code is revoked but revoked_at is null: when the revocation took effect "
                "is not recorded, so a decision taken before it cannot be told from one after"
            )
        failures, undecidable = _check_freshness(
            status.get("recorded_at"), receipt["issued_at"], max_age
        )
        checks.authority_failures.extend(failures)
        checks.authority_undecidable.extend(undecidable)
        return checks

    if schema in V3_SCHEMAS:
        leaves = receipt.get("leaves")
        if not isinstance(leaves, list) or not leaves:
            checks.integrity_undecidable.append("receipt carries no leaves")
            return checks
        domain = receipt.get("merkle_domain") or {}
        if domain.get("leaf_prefix") != LEAF_PREFIX or domain.get("node_prefix") != NODE_PREFIX:
            checks.integrity_undecidable.append("merkle_domain does not name this project's prefixes")
            return checks
        expected = merkle_root(leaves)
        if receipt.get("merkle_root") != expected:
            checks.integrity_failures.append(
                f"merkle root is {receipt.get('merkle_root')}, recomputed {expected}"
            )
        if not _signature_ok(alg, pk, sig_hex, body):
            checks.integrity_failures.append(f"{alg} signature does not verify over the receipt body")
        return checks

    checks.integrity_undecidable.append(f"schema {schema!r} is not one this tool implements")
    return checks


EXIT_FOR = {PASS: EXIT_VERIFIED, FAIL: EXIT_REJECTED, INCONCLUSIVE: EXIT_INCONCLUSIVE}


def verdict(failures: list[str], undecidable: list[str]) -> str:
    """A definite failure outranks an unknown.

    If the evidence can be shown false, "we could not check something else" does
    not soften that into INCONCLUSIVE. The unknown is still listed beside the
    verdict, so nothing is hidden by the precedence.
    """
    if failures:
        return FAIL
    if undecidable:
        return INCONCLUSIVE
    return PASS


def combine(*verdicts: str) -> str:
    """The final answer is the most severe layer: FAIL beats INCONCLUSIVE beats PASS."""
    return max(verdicts, key=SEVERITY.__getitem__)


def report(receipt: dict, checks: Checks, as_json: bool, binding: dict | None = None) -> int:
    schema = receipt.get("schema")
    profile = receipt.get("profile")
    decision = receipt.get("decision")
    final = checks.final

    if as_json:
        payload = {
            "schema": schema,
            "profile": profile,
            "decision": decision,
            "integrity_verdict": checks.integrity,
            "authority_verdict": checks.authority,
            "final_verdict": final,
            "exit_code": EXIT_FOR[final],
            "integrity": {
                "failures": checks.integrity_failures,
                "undecidable": checks.integrity_undecidable,
            },
            "authority": {
                "failures": checks.authority_failures,
                "undecidable": checks.authority_undecidable,
            },
            # Kept so a caller written against 0.3.x keeps working: this is the
            # final verdict, not a separate judgement.
            "evidence_verdict": final,
            "failures": checks.failures,
            "undecidable": checks.undecidable,
        }
        if checks.notes:
            payload["notes"] = checks.notes
        if binding is not None:
            payload["operator_binding"] = binding
        print(json.dumps(payload))
    else:
        head = f"{final}: {profile or schema}"
        if decision:
            head += f" decision={decision}"
        print(head)
        for label, layer, failures, undecidable in (
            ("integrity", checks.integrity, checks.integrity_failures, checks.integrity_undecidable),
            ("authority", checks.authority, checks.authority_failures, checks.authority_undecidable),
        ):
            print(f"  {label}: {layer}")
            for item in failures:
                print(f"    FAIL {item}")
            for item in undecidable:
                print(f"    ?    {item}")
        for note in checks.notes:
            print(f"  note {note}")
        if binding is not None and binding.get("signer_id"):
            same = binding.get("same_operator")
            relation = {
                True: "same operator as actor",
                False: "different operator from actor",
                None: "actor names no operator",
            }[same]
            print(f"  signer {binding['signer_id']} ({relation})")
    return EXIT_FOR[final]


def _diagnose(alg: str, pk: bytes, sig: bytes, ok: bool) -> str:
    """Say what the failure was, since a bare false is not actionable."""
    if alg not in ALGS:
        return f"unknown algorithm {alg!r}"
    impl, pk_len, sig_len = ALGS[alg]
    if len(pk) != pk_len:
        return f"public key is {len(pk)} bytes, {alg} needs {pk_len}"
    if len(sig) != sig_len:
        return f"signature is {len(sig)} bytes, {alg} needs {sig_len}"
    return f"{alg} signature verifies" if ok else f"{alg} signature does not verify"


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
        help=f"force a rule set ({PROFILE_WIMSE_V1}, {PROFILE_WIMSE_V2} or {V4}); "
        "by default the receipt's own profile decides",
    )
    parser.add_argument(
        "--max-status-age",
        type=int,
        default=STATUS_MAX_AGE_SECONDS,
        metavar="SECONDS",
        help="how old a status read may be relative to issued_at before the authority layer "
        f"stops answering (default {STATUS_MAX_AGE_SECONDS}, 0 disables)",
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

        results = [
            (receipt, check_receipt(receipt, pk, args.profile, args.max_status_age))
            for receipt in receipts
        ]

        if args.pair:
            (receipt_a, a), (receipt_b, b) = results
            log_a = (receipt_a.get("receiver_observation") or {}).get("log_id")
            log_b = (receipt_b.get("receiver_observation") or {}).get("log_id")
            same_log = log_a is not None and log_a == log_b
            contrast = {"A": a.final, "B": b.final, "distinguished": a.final != b.final}
            if args.as_json:
                print(
                    json.dumps(
                        {
                            "shared_log_id": log_a if same_log else None,
                            "log_matches": same_log,
                            "cases": {
                                name: {
                                    "receipt_id": receipt.get("receipt_id"),
                                    "integrity_verdict": checks.integrity,
                                    "authority_verdict": checks.authority,
                                    "final_verdict": checks.final,
                                    "integrity": {
                                        "failures": checks.integrity_failures,
                                        "undecidable": checks.integrity_undecidable,
                                    },
                                    "authority": {
                                        "failures": checks.authority_failures,
                                        "undecidable": checks.authority_undecidable,
                                    },
                                }
                                for name, (receipt, checks) in (
                                    ("A", (receipt_a, a)),
                                    ("B", (receipt_b, b)),
                                )
                            },
                            "contrast": contrast,
                        },
                        indent=2,
                        sort_keys=True,
                    )
                )
            else:
                print(f"receiver log: {log_a}  (shared: {same_log})")
                for name, checks in (("A", a), ("B", b)):
                    print(
                        f"  case {name}: {checks.final} "
                        f"(integrity {checks.integrity}, authority {checks.authority})"
                    )
                    for item in checks.failures:
                        print(f"    FAIL {item}")
                    for item in checks.undecidable:
                        print(f"    ?    {item}")
                print(f"  distinguished: {contrast['distinguished']}")
                print(
                    "NOT-AN-AUTHORITY-CLAIM: arrival alone is reported; neither case establishes "
                    "whether the action was permitted."
                )
            if FAIL in (a.final, b.final):
                return EXIT_REJECTED
            if INCONCLUSIVE in (a.final, b.final):
                return EXIT_INCONCLUSIVE
            return EXIT_VERIFIED

        receipt, checks = results[0]
        binding = (
            operator_binding(receipt)
            if receipt.get("schema") == V4 or receipt.get("profile") in WIMSE_PROFILES
            else None
        )
        return report(receipt, checks, args.as_json, binding)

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
            "evidence_verdict": PASS if ok else FAIL,
            "public_key_bytes": len(pk),
            "signature_bytes": len(sig),
            "message_bytes": len(message),
            "detail": detail,
        }))
    else:
        print(("PASS " if ok else "FAIL ") + detail)
    return EXIT_VERIFIED if ok else EXIT_REJECTED


if __name__ == "__main__":
    sys.exit(main())
