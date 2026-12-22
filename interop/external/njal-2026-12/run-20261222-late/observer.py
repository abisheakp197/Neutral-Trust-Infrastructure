#!/usr/bin/env python3
"""Observer-fallback verification for JustTP #161, run of 2026-12-22.

Three cases, three verdicts, one signed observer record each. The receiver seed is
read from disk and never printed, logged or written into any record.

    NTI_RECEIVER_SEED=/path/to/seed python3 observer.py

Re-running this mints new records with the current time. The committed records keep
the timestamp of the run they describe (2026-12-22T11:38:48Z) and are checked, not
regenerated, by `verification-output.json` in this folder.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
from datetime import datetime, timezone, timedelta
from pathlib import Path

from nacl.signing import SigningKey

RUN_DIR = Path(__file__).resolve().parent
SEED_PATH = Path(os.environ.get(
    "NTI_RECEIVER_SEED", "/workspace/.secrets/justtp-receiver-nti-20261219.seed"))

RECEIVER_ID = "receiver:nti-open-agent-audit"
KEY_ID = "receipt-nti-20261219"
PINNED_PUBLIC_KEY = "7RzVE8MzIcuRowrTDoZfizag_sujSRu_6lGrmjHP7Js"
PINNED_THUMBPRINT = "KMLnR7uaO4S2w98y5AB0idYtUkas0pmTT4xoKvnUefE"
SCHEMA = "nti.observer-record/1"

# Njål's pins, SHA-256 over the exact file bytes.
PINNED_FILE_DIGESTS = {
    "case1-mutated-effect.json": "47264b3c63b04026596ab10a1e3ff8f38c1ff3d99c3b3dec485740086e01c992",
    "case2-mutated-effect.json": "47264b3c63b04026596ab10a1e3ff8f38c1ff3d99c3b3dec485740086e01c992",
    "case2-authorised-baseline-effect.json": "f88aab6781002fe3314f232141b32e40dfdbf890058860e545607a3c7787fcde",
    "case3-observation-unsealed.json": "023d60fe2b33a4fdde5121f430d4583349ccc26a1e74f1a504975dd75c0e88f1",
}
EXPECTED_AUTHORIZER_BOUND_DIGEST = "f88aab6781002fe3314f232141b32e40dfdbf890058860e545607a3c7787fcde"

PASS, FAIL, INCONCLUSIVE = "PASS", "FAIL", "INCONCLUSIVE"


def b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def canonical(value) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def thumbprint(public_key_b64url: str) -> str:
    jwk = {"crv": "Ed25519", "kty": "OKP", "x": public_key_b64url}
    return b64url(hashlib.sha256(canonical(jwk)).digest())


def load_seed() -> bytes:
    lines = [ln for ln in SEED_PATH.read_text().splitlines() if ln.strip()]
    if len(lines) != 1:
        raise SystemExit("seed file must hold exactly one non-empty line")
    seed = bytes.fromhex(lines[0].strip())
    if len(seed) != 32:
        raise SystemExit(f"seed is {len(seed)} bytes, expected 32")
    return seed


def stamp(moment: datetime) -> tuple[str, str]:
    ist = moment.astimezone(timezone(timedelta(hours=5, minutes=30)))
    return (moment.strftime("%Y-%m-%dT%H:%M:%SZ"),
            ist.strftime("%Y-%m-%dT%H:%M:%S%z")[:-2] + ":" + ist.strftime("%z")[-2:])


def case1() -> tuple[str, str, dict]:
    path = RUN_DIR / "case1-mutated-effect.json"
    body = json.loads(path.read_text())
    if not isinstance(body.get("effect"), dict):
        return FAIL, "effect object missing; the artifact is not a representational record", {}
    # No expected digest was supplied for Case 1, so the only question answerable
    # here is whether the artifact is well formed and internally consistent.
    return (PASS,
            "representational integrity only: artifact parses, effect object present, "
            "no expected digest supplied for comparison",
            {"expected_digest": None, "actual_digest": sha256_file(path)})


def case2() -> tuple[str, str, dict]:
    mutated = RUN_DIR / "case2-mutated-effect.json"
    baseline = RUN_DIR / "case2-authorised-baseline-effect.json"
    actual = sha256_file(mutated)
    recomputed = sha256_file(baseline)
    if recomputed != EXPECTED_AUTHORIZER_BOUND_DIGEST:
        return (INCONCLUSIVE,
                "baseline digest does not reproduce Njål's expected authorizer-bound digest; "
                "expected value cannot be recomputed from the supplied artifacts",
                {"expected_digest": EXPECTED_AUTHORIZER_BOUND_DIGEST, "actual_digest": actual})
    if actual != EXPECTED_AUTHORIZER_BOUND_DIGEST:
        baseline_effect = json.loads(baseline.read_text())["effect"]
        mutated_effect = json.loads(mutated.read_text())["effect"]
        return (FAIL,
                f"payload digest {actual[:16]}… does not match the authorizer-bound digest "
                f"{EXPECTED_AUTHORIZER_BOUND_DIGEST[:16]}…; authorised effect {baseline_effect} "
                f"was delivered as {mutated_effect}",
                {"expected_digest": EXPECTED_AUTHORIZER_BOUND_DIGEST, "actual_digest": actual})
    return PASS, "payload digest matches the authorizer-bound digest", {
        "expected_digest": EXPECTED_AUTHORIZER_BOUND_DIGEST, "actual_digest": actual}


def case3() -> tuple[str, str, dict]:
    path = RUN_DIR / "case3-observation-unsealed.json"
    body = json.loads(path.read_text())
    actual = sha256_file(path)
    problems = []
    if body.get("protocol") != "reht-mcp-evidence/1":
        problems.append(f"protocol is {body.get('protocol')!r}, expected 'reht-mcp-evidence/1'")
    if "seal" in body:
        problems.append("seal field present")
    if "signature" in body:
        problems.append("signature field present")
    if body.get("key_id") != "rmcp-observation-1":
        problems.append(f"key_id is {body.get('key_id')!r}")
    if not problems:
        return (INCONCLUSIVE,
                "observation carries no seal and no signature, so nothing binds it to a key; "
                "an unsealed observation cannot raise or lower a verdict",
                {"expected_digest": None, "actual_digest": actual})
    return FAIL, "; ".join(problems), {"expected_digest": None, "actual_digest": actual}


def main() -> int:
    seed = load_seed()
    key = SigningKey(seed)
    public_key = b64url(bytes(key.verify_key))
    if public_key != PINNED_PUBLIC_KEY:
        raise SystemExit(f"derived public key does not match the pin: {public_key}")
    if thumbprint(public_key) != PINNED_THUMBPRINT:
        raise SystemExit("derived thumbprint does not match the pin")

    observed_at = datetime.now(timezone.utc).replace(microsecond=0)
    utc_stamp, ist_stamp = stamp(observed_at)

    digest_report = {}
    for name, pinned in PINNED_FILE_DIGESTS.items():
        got = sha256_file(RUN_DIR / name)
        digest_report[name] = {"pinned": pinned, "actual": got, "match": got == pinned}
    if not all(v["match"] for v in digest_report.values()):
        raise SystemExit("digest mismatch against Njål's pins: " + json.dumps(digest_report, indent=2))

    print("== digest check (SHA-256 over exact bytes) ==")
    for name, v in digest_report.items():
        print(f"   {'MATCH' if v['match'] else 'MISMATCH'}  {v['actual']}  {name}")

    print("\n== pinned identity ==")
    print(f"   public_key {public_key}")
    print(f"   thumbprint {thumbprint(public_key)}")
    print(f"   key_id     {KEY_ID}")

    cases = [("case1-mutated-effect.json", case1), ("case2-mutated-effect.json", case2),
             ("case3-observation-unsealed.json", case3)]
    records = []
    print("\n== verdicts ==")
    for name, fn in cases:
        verdict, reason, extra = fn()
        record = {
            "schema": SCHEMA,
            "receiver_id": RECEIVER_ID,
            "key_id": KEY_ID,
            "case": name,
            "input_sha256": digest_report[name]["actual"],
            "observed_verdict": verdict,
            "reason": reason,
            "mode": "observer-fallback",
            "observed_at_utc": utc_stamp,
            "observed_at_ist": ist_stamp,
            "note": ("REHT does not sign in this receiver identity. This record is signed by the "
                     "NTI observer key named above; it attests what the observer computed, not "
                     "what REHT asserts."),
        }
        if extra.get("expected_digest"):
            record["expected_digest"] = extra["expected_digest"]
        record["signature"] = {
            "alg": "Ed25519",
            "key_id": KEY_ID,
            "public_key": public_key,
            "value": b64url(key.sign(canonical(record)).signature),
        }
        out = RUN_DIR / f"observer-record-{name}"
        out.write_text(json.dumps(record, indent=2, sort_keys=True) + "\n")
        records.append(record)
        print(f"   {verdict:<13} {name}\n                 {reason}")

    print(f"\n== timestamps ==\n   UTC {utc_stamp}\n   IST {ist_stamp}")

    print("\n== signed observer records ==")
    for record in records:
        print(json.dumps(record, indent=2, sort_keys=True))
        print()

    # Self-check: every record verifies against the pinned public key.
    verify_key = key.verify_key
    for record in records:
        body = {k: v for k, v in record.items() if k != "signature"}
        raw = base64.urlsafe_b64decode(record["signature"]["value"] + "==")
        verify_key.verify(canonical(body), raw)
    print("== signature self-check: all records verify against the pinned key ==")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
