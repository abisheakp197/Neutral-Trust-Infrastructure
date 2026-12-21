#!/usr/bin/env python3
"""Join an NTI receipt to a Firecrawl SIEM audit event.

Firecrawl does not sign its SIEM events, and nothing in this file asks it to. The
caller of the MCP tool does two things instead:

1. it sends its receipt id as a correlation id with the request, and Firecrawl
   echoes that id on the audit event it streams to the customer's SIEM;
2. it signs what came back, with the same id inside the Merkle root.

A reader who holds both records can then check four things:

    C1  the receipt verifies offline against the caller's pinned key
    C2  the receipt id equals the correlation id on the event, byte for byte
    C3  the event's URL, status, outcome and time agree with what the receipt binds
    C4  the response digest equals the digest of the payload the reader holds

What this buys: agreement between two independent producers about one fetch. What
it does not buy: a signature by Firecrawl. The event is not attested, so C2 is a
correlation and not a cryptographic binding. Read `join-demo/README.md` for the
limitation spelled out, and do not describe this as Firecrawl-signed evidence.

    python siem_join.py check  --receipt join-demo/receipt.json \\
                               --public-key join-demo/signer.pub \\
                               --event join-demo/siem-event.json \\
                               --payload join-demo/payload.json
    python siem_join.py build  --payload join-demo/payload.json --url https://example.com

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
    correlation_id: str | None = None
    conditions: list[Condition] = field(default_factory=list)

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
            "correlation_id": self.correlation_id,
            "conditions": [asdict(c) for c in self.conditions],
        }


def _cond(name: str, title: str, verdict: str, detail: str) -> Condition:
    return Condition(name=name, title=title, verdict=verdict, detail=detail)


def _parse_iso(value: str) -> datetime:
    moment = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    return moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)


def _correlation_values(event: dict) -> list[str]:
    """Every correlation value the event carries, in whatever shape it uses.

    The transport for these is not pinned down in Firecrawl's documentation at the
    time of writing, so the checker accepts a mapping, a list or a single string
    rather than assuming one.
    """
    raw = event.get("correlation_ids")
    if raw is None:
        return []
    if isinstance(raw, str):
        return [raw]
    if isinstance(raw, dict):
        return [str(v) for v in raw.values() if isinstance(v, (str, int))]
    if isinstance(raw, list):
        return [str(v) for v in raw]
    return []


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
    if not receipt_path.exists():
        return _cond("C1", "receipt verifies offline", INCONCLUSIVE, f"no receipt at {receipt_path}")
    if not public_key_path.exists():
        return _cond("C1", "receipt verifies offline", INCONCLUSIVE, f"no public key at {public_key_path}")
    code, verdict = verify_offline(receipt_path, public_key_path)
    final = verdict.get("final_verdict")
    detail = (f"final={final} integrity={verdict.get('integrity_verdict')} "
              f"authority={verdict.get('authority_verdict')} exit={code}")
    if "error" in verdict:
        return _cond("C1", "receipt verifies offline", INCONCLUSIVE, f"verifier said nothing usable: {verdict['error']}")
    return _cond("C1", "receipt verifies offline", PASS if final == PASS else FAIL, detail)


# --------------------------------------------------------------------------- #
# C2: the correlation id matches, byte for byte
# --------------------------------------------------------------------------- #
def check_c2(receipt: dict, event: dict) -> Condition:
    title = "receipt id equals the event correlation id"
    receipt_id = receipt.get("receipt_id")
    observed = (receipt.get("receiver_observation") or {}).get("receipt_id")
    if not isinstance(receipt_id, str) or not receipt_id:
        return _cond("C2", title, INCONCLUSIVE, "receipt carries no receipt_id")
    if observed != receipt_id:
        return _cond("C2", title, FAIL,
                     f"observation.receipt_id {observed!r} does not match receipt_id {receipt_id!r}")
    values = _correlation_values(event)
    if not values:
        return _cond("C2", title, INCONCLUSIVE, "event carries no correlation_ids field")
    if receipt_id in values:
        return _cond("C2", title, PASS, f"{receipt_id} present verbatim on the event")
    folded = [v for v in values if v.strip().lower() == receipt_id.strip().lower()]
    hint = " (a case-insensitive match exists, which does not count)" if folded else ""
    return _cond("C2", title, FAIL, f"event correlations {values} do not contain {receipt_id!r}{hint}")


# --------------------------------------------------------------------------- #
# C3: URL, status, outcome and time agree
# --------------------------------------------------------------------------- #
def check_c3(receipt: dict, event: dict, skew_seconds: int, tool: str) -> Condition:
    title = "event URL, status, outcome and time agree"
    fetch = event.get("fetch") or {}
    url = fetch.get("url")
    if not isinstance(url, str) or not url:
        return _cond("C3", title, INCONCLUSIVE, "event carries no fetch.url")

    bound = (receipt.get("action") or {}).get("payload_hash")
    recomputed = sha256_hex(canonical_bytes({"tool": tool, "url": url}))
    if bound != recomputed:
        return _cond("C3", title, FAIL,
                     f"payload_hash {bound} is not sha256(canonical(tool={tool!r}, url={url!r})) {recomputed}")

    status = fetch.get("http_status")
    outcome = event.get("outcome")
    if status is None or outcome is None:
        return _cond("C3", title, INCONCLUSIVE, "event carries no http_status or outcome")
    if not (isinstance(status, int) and 200 <= status < 300):
        return _cond("C3", title, FAIL, f"event status {status!r} is not a 2xx fetch")
    if outcome != "success":
        return _cond("C3", title, FAIL, f"event outcome {outcome!r} is not 'success'")

    observed = (receipt.get("receiver_observation") or {}).get("observed_through") \
        or (receipt.get("receiver_observation") or {}).get("recorded_at")
    ended = fetch.get("ended_at") or fetch.get("started_at") or event.get("timestamp")
    if not observed or not ended:
        return _cond("C3", title, INCONCLUSIVE, "no comparable timestamps on both records")
    try:
        delta = abs((_parse_iso(observed) - _parse_iso(ended)).total_seconds())
    except ValueError:
        return _cond("C3", title, INCONCLUSIVE, f"unparseable timestamp: {observed!r} / {ended!r}")
    if delta > skew_seconds:
        return _cond("C3", title, FAIL,
                     f"event ended {delta:.0f}s from receipt observation, skew is {skew_seconds}s")
    return _cond("C3", title, PASS,
                 f"url bound, status {status}, outcome {outcome}, delta {delta:.0f}s")


# --------------------------------------------------------------------------- #
# C4: the bytes the reader holds are the bytes that were signed
# --------------------------------------------------------------------------- #
def check_c4(receipt: dict, payload) -> Condition:
    title = "payload digest equals the observed response digest"
    signed = (receipt.get("receiver_observation") or {}).get("response_digest")
    if not signed:
        return _cond("C4", title, INCONCLUSIVE, "receipt carries no response_digest")
    actual = sha256_hex(canonical_bytes(payload))
    if actual == signed:
        return _cond("C4", title, PASS, f"{actual}")
    return _cond("C4", title, FAIL, f"payload hashes to {actual}, receipt says {signed}")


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

    result.correlation_id = receipt.get("receipt_id")
    result.conditions.append(check_c1(Path(receipt_path), Path(public_key_path)))
    result.conditions.extend([
        check_c2(receipt, event),
        check_c3(receipt, event, skew_seconds, tool),
        check_c4(receipt, payload),
    ])
    return result


def cmd_check(args) -> int:
    result = check_join(
        receipt_path=Path(args.receipt), public_key_path=Path(args.public_key),
        event_path=Path(args.event), payload_path=Path(args.payload),
        skew_seconds=args.skew, tool=args.tool,
    )
    if args.json:
        print(json.dumps(result.to_dict(), indent=2))
    else:
        print(f"correlation : {result.correlation_id}")
        for c in result.conditions:
            print(f"  {c.name} {c.verdict:<12} {c.title}")
            print(f"      {c.detail}")
        print(f"join        : {result.verdict} (exit {result.exit_code})")
    return result.exit_code


def cmd_build(args) -> int:
    payload = json.loads(Path(args.payload).read_text())
    correlation_id = args.correlation_id or str(uuid.uuid4())
    key = PqcKeyPair()
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    receipt = build_receipt(
        response=payload, call_id=f"call-{correlation_id[:8]}", url=args.url, key=key,
        source_version=args.source_version, receipt_id=correlation_id,
    )
    (out / "receipt.json").write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n")
    (out / "signer.pub").write_text(key.public_key_hex() + "\n")
    print(f"correlation : {correlation_id}")
    print(f"receipt     : {out / 'receipt.json'}")
    print(f"public key  : {out / 'signer.pub'}")
    return 0


def build_event(*, url: str, correlation_id: str, observed_through: str,
                http_status: int = 200, outcome: str = "success") -> dict:
    """The shape Firecrawl documents for one SIEM audit event.

    Field names follow docs.firecrawl.dev/features/siem: the fetch, the outcome,
    attribution, job grouping and the caller's correlation ids. The transport for
    the correlation ids is not pinned down in that page, so this models a mapping.
    """
    end = _parse_iso(observed_through)
    start = end.replace(microsecond=0)
    return {
        "event_type": "firecrawl.siem.scrape",
        "fetch": {
            "url": url,
            "domain": url.split("//", 1)[-1].split("/", 1)[0],
            "http_status": http_status,
            "started_at": start.isoformat().replace("+00:00", "Z"),
            "ended_at": end.isoformat().replace("+00:00", "Z"),
        },
        "outcome": outcome,
        "attribution": {"api_key_id": "key_demo", "api_key_name": "nti-demo", "workflow": "scrape"},
        "job": {"request_id": f"req_{uuid.uuid4().hex[:16]}"},
        "correlation_ids": {"nti-receipt-id": correlation_id},
    }


def cmd_demo(args) -> int:
    """Write payload, receipt, public key and matching SIEM event, then check them."""
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    payload = json.loads((HERE / "fixtures" / "example-com.json").read_text())
    (out / "payload.json").write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n")

    key = PqcKeyPair()
    correlation_id = args.correlation_id or str(uuid.uuid4())
    receipt = build_receipt(
        response=payload, call_id=f"call-{correlation_id[:8]}", url=args.url, key=key,
        source_version=args.source_version, receipt_id=correlation_id,
    )
    (out / "receipt.json").write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n")
    (out / "signer.pub").write_text(key.public_key_hex() + "\n")

    event = build_event(url=args.url, correlation_id=correlation_id,
                        observed_through=receipt["receiver_observation"]["observed_through"])
    (out / "siem-event.json").write_text(json.dumps(event, indent=2, sort_keys=True) + "\n")

    result = check_join(receipt_path=out / "receipt.json", public_key_path=out / "signer.pub",
                        event_path=out / "siem-event.json", payload_path=out / "payload.json",
                        skew_seconds=args.skew, tool=args.tool)
    print(f"wrote {out}/payload.json receipt.json signer.pub siem-event.json")
    print(f"correlation : {correlation_id}")
    for c in result.conditions:
        print(f"  {c.name} {c.verdict:<12} {c.title}")
        print(f"      {c.detail}")
    print(f"join        : {result.verdict} (exit {result.exit_code})")
    return result.exit_code


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)

    check = sub.add_parser("check", help="check the four join conditions")
    check.add_argument("--receipt", required=True)
    check.add_argument("--public-key", required=True)
    check.add_argument("--event", required=True)
    check.add_argument("--payload", required=True)
    check.add_argument("--skew", type=int, default=DEFAULT_SKEW_SECONDS,
                       help=f"allowed seconds between event and receipt (default {DEFAULT_SKEW_SECONDS})")
    check.add_argument("--tool", default=TOOL, help=f"tool name bound in payload_hash (default {TOOL})")
    check.add_argument("--json", action="store_true")
    check.set_defaults(func=cmd_check)

    build = sub.add_parser("build", help="mint a receipt whose id is the correlation id")
    build.add_argument("--payload", required=True, help="the response bytes the caller received")
    build.add_argument("--url", required=True)
    build.add_argument("--correlation-id", default=None, help="default: a fresh uuid4")
    build.add_argument("--out", default=str(HERE / "join-demo"))
    build.add_argument("--source-version", default="firecrawl-mcp/stand-in")
    build.set_defaults(func=cmd_build)

    demo = sub.add_parser("demo", help="write the four artefacts to --out and check them")
    demo.add_argument("--url", default="https://example.com")
    demo.add_argument("--out", default=str(HERE / "join-demo"))
    demo.add_argument("--correlation-id", default=None)
    demo.add_argument("--source-version", default="firecrawl-mcp/stand-in")
    demo.add_argument("--skew", type=int, default=DEFAULT_SKEW_SECONDS)
    demo.add_argument("--tool", default=TOOL)
    demo.set_defaults(func=cmd_demo)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
