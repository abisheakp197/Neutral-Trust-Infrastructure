#!/usr/bin/env python3
"""Join an NTI receipt to a Firecrawl SIEM audit event.

Firecrawl does not sign its SIEM events, and nothing here asks it to. What their
team confirmed on 2026-12-20 is enough:

* every SIEM event carries a per-fetch `scrape_id`, and the scrape response
  returns the same value to the caller as `metadata.scrapeId`;
* every event carries a `request_id`, shared by all URLs of one API request;
* `auditMetadata` sent in the request body is echoed verbatim on the event, and
  on Cribl it appears unchanged at the top level of the JSON.

The strongest join uses Firecrawl's own identifier, because `metadata.scrapeId`
sits inside the response body and the response body is what the receipt hashes.
Nothing caller-chosen has to be trusted for it:

    event.scrape_id  ==  payload.data.metadata.scrapeId
                     ->  response_digest      (C5)
                     ->  Merkle root          (C1)
                     ->  signature

`auditMetadata` is the second join and the weaker one: the caller chooses it, so
it can only corroborate. It is checked separately and never folded into the
scrape-id result, and it is skipped when the caller did not send it.

    C1  the receipt verifies offline against the caller's pinned key
    C2  event scrape_id equals the scrapeId inside the signed response
    C3  auditMetadata echoed verbatim, checked only when one was sent
    C4  event URL, status, outcome and time agree with what the receipt binds
    C5  the response digest equals the digest of the payload the reader holds

    python siem_join.py demo
    python siem_join.py check --receipt join-demo/receipt.json \\
        --public-key join-demo/signer.pub --event join-demo/siem-event.json \\
        --payload join-demo/payload.json

Exit codes follow the verifier: 0 PASS, 1 FAIL, 2 INCONCLUSIVE, 64 usage error.
"""
from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from demo import build_receipt
from nti_conformance.canonical import canonical_bytes, sha256_hex
from ube_foundation import PqcKeyPair

HERE = Path(__file__).resolve().parent
TOOL = "firecrawl_scrape"
PASS, FAIL, INCONCLUSIVE = "PASS", "FAIL", "INCONCLUSIVE"
EXIT = {PASS: 0, FAIL: 1, INCONCLUSIVE: 2}
EXIT_USAGE = 64
SEVERITY = {PASS: 0, INCONCLUSIVE: 1, FAIL: 2}
DEFAULT_SKEW_SECONDS = 300

SCRAPE_ID_KEYS = ("scrape_id", "scrapeId", "scrapeID")
REQUEST_ID_KEYS = ("request_id", "requestId", "requestID")
AUDIT_KEYS = ("audit_metadata", "auditMetadata")
NESTED = ("fetch", "job", "request", "attribution", "metadata", "data")


# --------------------------------------------------------------------------- #
# verdict assembly
# --------------------------------------------------------------------------- #
@dataclass
class Condition:
    name: str
    title: str
    verdict: str
    detail: str


@dataclass
class JoinResult:
    receipt_id: str | None = None
    scrape_id: str | None = None
    conditions: list[Condition] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    @property
    def verdict(self) -> str:
        if not self.conditions:
            return INCONCLUSIVE
        return max((c.verdict for c in self.conditions), key=lambda v: SEVERITY[v])

    @property
    def exit_code(self) -> int:
        return EXIT[self.verdict]

    def to_dict(self) -> dict:
        return {
            "verdict": self.verdict,
            "receipt_id": self.receipt_id,
            "scrape_id": self.scrape_id,
            "checks": [asdict(c) for c in self.conditions],
            "notes": self.notes,
        }


def _cond(name: str, title: str, verdict: str, detail: str) -> Condition:
    return Condition(name=name, title=title, verdict=verdict, detail=detail)


def _parse_iso(value: str) -> datetime:
    moment = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    return moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)


def _lookup(mapping, keys, containers=NESTED):
    """First of `keys` at the top level, else inside a known container."""
    if not isinstance(mapping, dict):
        return None
    for key in keys:
        if key in mapping:
            return mapping[key]
    for container in containers:
        inner = mapping.get(container)
        if isinstance(inner, dict):
            for key in keys:
                if key in inner:
                    return inner[key]
    return None


def _as_text(value) -> str | None:
    if isinstance(value, str) and value:
        return value
    if isinstance(value, (int, float)):
        return str(value)
    return None


# --------------------------------------------------------------------------- #
# C1: the receipt verifies offline with an implementation the signer did not write
# --------------------------------------------------------------------------- #
def verifier_command() -> list[str]:
    found = shutil.which("nti-conformance")
    return [found] if found else [sys.executable, "-m", "nti_conformance.cli"]


def verify_offline(receipt_path: Path, public_key_path: Path) -> tuple[int, dict]:
    proc = subprocess.run(
        [*verifier_command(), "--receipt", str(receipt_path),
         "--public-key", str(public_key_path), "--json"],
        capture_output=True, text=True,
    )
    try:
        return proc.returncode, json.loads(proc.stdout)
    except json.JSONDecodeError:
        return proc.returncode, {"error": (proc.stdout + proc.stderr)[-400:]}


def check_c1(receipt_path: Path, public_key_path: Path) -> Condition:
    title = "receipt verifies offline"
    if not receipt_path.exists():
        return _cond("C1", title, INCONCLUSIVE, f"no receipt at {receipt_path}")
    if not public_key_path.exists():
        return _cond("C1", title, INCONCLUSIVE, f"no public key at {public_key_path}")
    code, verdict = verify_offline(receipt_path, public_key_path)
    if "error" in verdict:
        return _cond("C1", title, INCONCLUSIVE, f"verifier said nothing usable: {verdict['error']}")
    final = verdict.get("final_verdict")
    detail = (f"final={final} integrity={verdict.get('integrity_verdict')} "
              f"authority={verdict.get('authority_verdict')} exit={code}")
    return _cond("C1", title, PASS if final == PASS else FAIL, detail)


# --------------------------------------------------------------------------- #
# C2: Firecrawl's per-fetch id, which is inside the bytes that were signed
# --------------------------------------------------------------------------- #
def scrape_id_from_payload(payload) -> str | None:
    data = payload.get("data") if isinstance(payload, dict) else None
    metadata = data.get("metadata") if isinstance(data, dict) else None
    return _as_text((metadata or {}).get("scrapeId"))


def scrape_id_from_event(event) -> str | None:
    return _as_text(_lookup(event, SCRAPE_ID_KEYS, ("fetch", "job", "data", "request")))


def check_c2_scrape_id(event: dict, payload) -> Condition:
    title = "event scrape_id equals the scrapeId in the signed response"
    in_event = scrape_id_from_event(event)
    in_payload = scrape_id_from_payload(payload)
    if in_event is None:
        return _cond("C2", title, INCONCLUSIVE, "event carries no scrape_id")
    if in_payload is None:
        return _cond("C2", title, INCONCLUSIVE, "payload carries no data.metadata.scrapeId")
    if in_event == in_payload:
        return _cond("C2", title, PASS,
                     f"{in_payload} — the same value is inside the hashed response body")
    return _cond("C2", title, FAIL,
                 f"event scrape_id {in_event!r} does not equal payload metadata.scrapeId {in_payload!r}")


# --------------------------------------------------------------------------- #
# C3: the caller-chosen metadata, which can only corroborate
# --------------------------------------------------------------------------- #
def check_c3_audit_metadata(receipt: dict, event: dict) -> Condition | None:
    """None when no auditMetadata was sent: an unsent field is not a pass."""
    raw = _lookup(event, AUDIT_KEYS, ("request", "metadata", "attribution", "data"))
    if raw is None:
        return None
    receipt_id = receipt.get("receipt_id")
    title = "auditMetadata echoed verbatim"
    if isinstance(raw, dict):
        values = [str(v) for v in raw.values() if isinstance(v, (str, int, float))]
    else:
        single = _as_text(raw)
        values = [single] if single else []
    if not values:
        return _cond("C3", title, INCONCLUSIVE, f"auditMetadata present but empty: {raw!r}")
    if receipt_id in values:
        return _cond("C3", title, PASS, f"{receipt_id} present unchanged")
    return _cond("C3", title, FAIL,
                 f"sent {receipt_id!r}, event carries {raw!r}. On Cribl that is a mismatch worth "
                 f"investigating; on Microsoft Sentinel the customer's DCR maps fields into ASIM, "
                 f"so a rename here is expected and C2 still stands on its own")


# --------------------------------------------------------------------------- #
# C4: URL, status, outcome and time
# --------------------------------------------------------------------------- #
def check_c4_subject(receipt: dict, event: dict, skew_seconds: int, tool: str) -> Condition:
    title = "event URL, status, outcome and time agree"
    fetch = event.get("fetch") or {}
    url = fetch.get("url")
    if not isinstance(url, str) or not url:
        return _cond("C4", title, INCONCLUSIVE, "event carries no fetch.url")

    bound = (receipt.get("action") or {}).get("payload_hash")
    recomputed = sha256_hex(canonical_bytes({"tool": tool, "url": url}))
    if bound != recomputed:
        return _cond("C4", title, FAIL,
                     f"payload_hash {bound} is not sha256(canonical(tool={tool!r}, url={url!r})) {recomputed}")

    status = fetch.get("http_status")
    outcome = event.get("outcome")
    if status is None or outcome is None:
        return _cond("C4", title, INCONCLUSIVE, "event carries no http_status or outcome")
    if not (isinstance(status, int) and 200 <= status < 300):
        return _cond("C4", title, FAIL, f"event status {status!r} is not a 2xx fetch")
    if outcome != "success":
        return _cond("C4", title, FAIL, f"event outcome {outcome!r} is not 'success'")

    observation = receipt.get("receiver_observation") or {}
    observed = observation.get("observed_through") or observation.get("recorded_at")
    ended = fetch.get("ended_at") or fetch.get("started_at") or event.get("timestamp")
    if not observed or not ended:
        return _cond("C4", title, INCONCLUSIVE, "no comparable timestamps on both records")
    try:
        delta = abs((_parse_iso(observed) - _parse_iso(ended)).total_seconds())
    except ValueError:
        return _cond("C4", title, INCONCLUSIVE, f"unparseable timestamp: {observed!r} / {ended!r}")
    if delta > skew_seconds:
        return _cond("C4", title, FAIL,
                     f"event ended {delta:.0f}s from receipt observation, skew is {skew_seconds}s")
    return _cond("C4", title, PASS, f"url bound, status {status}, outcome {outcome}, delta {delta:.0f}s")


# --------------------------------------------------------------------------- #
# C5: the bytes the reader holds are the bytes that were signed
# --------------------------------------------------------------------------- #
def check_c5_payload(receipt: dict, payload) -> Condition:
    title = "payload digest equals the observed response digest"
    signed = (receipt.get("receiver_observation") or {}).get("response_digest")
    if not signed:
        return _cond("C5", title, INCONCLUSIVE, "receipt carries no response_digest")
    actual = sha256_hex(canonical_bytes(payload))
    if actual == signed:
        return _cond("C5", title, PASS, actual)
    return _cond("C5", title, FAIL, f"payload hashes to {actual}, receipt says {signed}")


# --------------------------------------------------------------------------- #
# orchestration
# --------------------------------------------------------------------------- #
def check_join(*, receipt_path: Path, public_key_path: Path, event_path: Path,
               payload_path: Path, skew_seconds: int = DEFAULT_SKEW_SECONDS,
               tool: str = TOOL) -> JoinResult:
    result = JoinResult()
    try:
        receipt = json.loads(Path(receipt_path).read_text())
        event = json.loads(Path(event_path).read_text())
        payload = json.loads(Path(payload_path).read_text())
    except FileNotFoundError as exc:
        result.conditions.append(_cond("C0", "inputs readable", INCONCLUSIVE, str(exc)))
        return result
    except json.JSONDecodeError as exc:
        result.conditions.append(_cond("C0", "inputs are valid JSON", INCONCLUSIVE, str(exc)))
        return result

    result.receipt_id = receipt.get("receipt_id")
    result.scrape_id = scrape_id_from_payload(payload)

    result.conditions.append(check_c1(Path(receipt_path), Path(public_key_path)))
    result.conditions.append(check_c2_scrape_id(event, payload))
    audit = check_c3_audit_metadata(receipt, event)
    if audit is None:
        result.notes.append("no auditMetadata on this request; C3 does not apply")
    else:
        result.conditions.append(audit)
    result.conditions.append(check_c4_subject(receipt, event, skew_seconds, tool))
    result.conditions.append(check_c5_payload(receipt, payload))

    request_id = _as_text(_lookup(event, REQUEST_ID_KEYS, ("job", "fetch", "request")))
    if request_id:
        result.notes.append(f"request_id {request_id} groups every URL of one API request")
    return result


def _print(result: JoinResult) -> None:
    print(f"receipt id  : {result.receipt_id}")
    print(f"scrape id   : {result.scrape_id}")
    for c in result.conditions:
        print(f"  {c.name} {c.verdict:<12} {c.title}")
        print(f"      {c.detail}")
    for note in result.notes:
        print(f"  note        {note}")
    print(f"join        : {result.verdict} (exit {result.exit_code})")


def cmd_check(args) -> int:
    result = check_join(
        receipt_path=Path(args.receipt), public_key_path=Path(args.public_key),
        event_path=Path(args.event), payload_path=Path(args.payload),
        skew_seconds=args.skew, tool=args.tool,
    )
    if args.json:
        print(json.dumps(result.to_dict(), indent=2))
    else:
        _print(result)
    return result.exit_code


# --------------------------------------------------------------------------- #
# artefacts
# --------------------------------------------------------------------------- #
def build_event(*, url: str, scrape_id: str, observed_through: str,
                http_status: int = 200, outcome: str = "success",
                request_id: str | None = None,
                audit_metadata: dict | None = None) -> dict:
    """One SIEM audit event in the shape Firecrawl described on 2026-12-20.

    `scrape_id` is per fetch; `request_id` is shared by every URL of one API
    request; `audit_metadata` is echoed from the request body. On Cribl these
    appear as-is at the top level; on Sentinel a customer DCR maps them into
    ASIM, which is the customer's transformation and not Firecrawl's.
    """
    end = _parse_iso(observed_through)
    event = {
        "event_type": "firecrawl.siem.scrape",
        "fetch": {
            "url": url,
            "domain": url.split("//", 1)[-1].split("/", 1)[0],
            "http_status": http_status,
            "started_at": end.replace(microsecond=0).isoformat().replace("+00:00", "Z"),
            "ended_at": end.isoformat().replace("+00:00", "Z"),
        },
        "outcome": outcome,
        "scrape_id": scrape_id,
        "request_id": request_id or f"req_{uuid.uuid4().hex[:16]}",
        "attribution": {"api_key_id": "key_demo", "api_key_name": "nti-demo", "workflow": "scrape"},
    }
    if audit_metadata is not None:
        event["audit_metadata"] = audit_metadata
    return event


def _write(path: Path, value) -> None:
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")


def cmd_demo(args) -> int:
    """Write payload, receipt, public key and matching SIEM event, then check them."""
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    payload = json.loads((HERE / "fixtures" / "example-com.json").read_text())
    _write(out / "payload.json", payload)

    scrape_id = scrape_id_from_payload(payload)
    if scrape_id is None:
        raise SystemExit("the fixture carries no data.metadata.scrapeId to join on")

    key = PqcKeyPair()
    receipt_id = args.correlation_id or str(uuid.uuid4())
    receipt = build_receipt(
        response=payload, call_id=f"call-{receipt_id[:8]}", url=args.url, key=key,
        source_version=args.source_version, receipt_id=receipt_id,
    )
    _write(out / "receipt.json", receipt)
    (out / "signer.pub").write_text(key.public_key_hex() + "\n")

    event = build_event(
        url=args.url, scrape_id=scrape_id,
        observed_through=receipt["receiver_observation"]["observed_through"],
        audit_metadata={"username": receipt_id},
    )
    _write(out / "siem-event.json", event)

    result = check_join(receipt_path=out / "receipt.json", public_key_path=out / "signer.pub",
                        event_path=out / "siem-event.json", payload_path=out / "payload.json",
                        skew_seconds=args.skew, tool=args.tool)
    print(f"wrote {out}/payload.json receipt.json signer.pub siem-event.json")
    _print(result)
    return result.exit_code


def cmd_build(args) -> int:
    payload = json.loads(Path(args.payload).read_text())
    receipt_id = args.correlation_id or str(uuid.uuid4())
    key = PqcKeyPair()
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    receipt = build_receipt(
        response=payload, call_id=f"call-{receipt_id[:8]}", url=args.url, key=key,
        source_version=args.source_version, receipt_id=receipt_id,
    )
    _write(out / "receipt.json", receipt)
    (out / "signer.pub").write_text(key.public_key_hex() + "\n")
    print(f"receipt id  : {receipt_id}")
    print(f"receipt     : {out / 'receipt.json'}")
    print(f"public key  : {out / 'signer.pub'}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)

    check = sub.add_parser("check", help="run the five checks")
    check.add_argument("--receipt", required=True)
    check.add_argument("--public-key", required=True)
    check.add_argument("--event", required=True)
    check.add_argument("--payload", required=True)
    check.add_argument("--skew", type=int, default=DEFAULT_SKEW_SECONDS,
                       help=f"allowed seconds between event and receipt (default {DEFAULT_SKEW_SECONDS})")
    check.add_argument("--tool", default=TOOL, help=f"tool name bound in payload_hash (default {TOOL})")
    check.add_argument("--json", action="store_true")
    check.set_defaults(func=cmd_check)

    demo = sub.add_parser("demo", help="write the four artefacts to --out and check them")
    demo.add_argument("--url", default="https://example.com")
    demo.add_argument("--out", default=str(HERE / "join-demo"))
    demo.add_argument("--correlation-id", default=None, help="the id sent as auditMetadata.username")
    demo.add_argument("--source-version", default="firecrawl-mcp/stand-in")
    demo.add_argument("--skew", type=int, default=DEFAULT_SKEW_SECONDS)
    demo.add_argument("--tool", default=TOOL)
    demo.set_defaults(func=cmd_demo)

    build = sub.add_parser("build", help="mint a receipt for a payload the caller received")
    build.add_argument("--payload", required=True)
    build.add_argument("--url", required=True)
    build.add_argument("--correlation-id", default=None, help="default: a fresh uuid4")
    build.add_argument("--out", default=str(HERE / "join-demo"))
    build.add_argument("--source-version", default="firecrawl-mcp/stand-in")
    build.set_defaults(func=cmd_build)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
