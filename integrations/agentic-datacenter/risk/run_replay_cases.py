"""Replay protection: the same signed request and assertion, submitted twice.

The gate reserves a single-use ``execution_id`` per request. The first submission
is allowed; an exact second submission inside the freshness window is refused
``REPLAY_DETECTED``. The reservation lives in a SQLite file, so it holds even
though the command transport starts a new adapter process for every decision.

The request used here is the attested-risk step from ``run_risk_cases.py``: the
adapter signs the risk assertion over the same request bytes on each submission,
and the replay guard runs before the engine is asked to authorize anything.

    python risk/run_replay_cases.py
    python risk/run_replay_cases.py --out risk/runs/nti-0.4.2-replay.json

Exit status is 0 only when every case matches its expectation.
"""

from __future__ import annotations

import argparse
import copy
import json
import sqlite3
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import run_risk_cases as risk  # noqa: E402

VERSION = "0.4.2"
WINDOW_SECS = 300


def row(
    case_id: str,
    title: str,
    expected: dict[str, Any],
    observed: dict[str, Any],
) -> dict[str, Any]:
    return {
        "id": case_id,
        "layer": "adapter",
        "title": title,
        "expected": expected,
        "observed": observed,
    }


def observed(answer: dict[str, Any], verified: bool | None = None, detail: str = "") -> dict[str, Any]:
    seen = {
        "verdict": answer.get("verdict"),
        "reason_codes": answer.get("reason_codes"),
        "reasons": answer.get("reasons"),
    }
    if verified is not None:
        seen["receipt_verified"] = verified
        seen["receipt_detail"] = detail
    return seen


def replay_detected(answer: dict[str, Any]) -> bool:
    return answer.get("verdict") == "DENY" and "REPLAY_DETECTED" in (answer.get("reason_codes") or [])


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", default=str(HERE / "runs" / f"nti-{VERSION}-replay.json"))
    args = parser.parse_args()

    rows: list[dict[str, Any]] = []
    failures = 0
    with tempfile.TemporaryDirectory() as tmp:
        fixture = risk.Fixture(Path(tmp))
        cache = Path(tmp) / "replay.sqlite3"
        env = {
            "ADC_NTI_REPLAY_CACHE": str(cache),
            "ADC_NTI_REPLAY_WINDOW_SECS": str(WINDOW_SECS),
        }
        key_hex = (Path(tmp) / "receipt-key.hex").read_text().strip()
        config = fixture.policy()
        request = risk.envelope()

        # RP-1: the first submission is authorized and receipted.
        first = fixture.run_adapter(config, request=request, extra_env=env)
        verified, why = risk.receipt_check(first, key_hex)
        rows.append(
            row(
                "RP-1",
                "first submission of a signed request and its assertion",
                {"verdict": "ALLOW", "receipt_verified": True},
                observed(first, verified, why),
            )
        )
        failures += 0 if (first.get("verdict") == "ALLOW" and verified) else 1

        # RP-2: the exact same bytes a second time, inside the window.
        second = fixture.run_adapter(config, request=request, extra_env=env)
        rows.append(
            row(
                "RP-2",
                "exact same signed request and assertion submitted again",
                {"verdict": "DENY", "reason_codes": ["REPLAY_DETECTED"]},
                observed(second),
            )
        )
        failures += 0 if replay_detected(second) else 1

        # RP-3: a different execution id is a different execution, so it is allowed.
        fresh = copy.deepcopy(request)
        fresh["request"]["execution_id"] = "exec-replay-fresh"
        third = fixture.run_adapter(config, request=fresh, extra_env=env)
        verified, why = risk.receipt_check(third, key_hex)
        rows.append(
            row(
                "RP-3",
                "a different execution_id is not blocked by the cache",
                {"verdict": "ALLOW", "receipt_verified": True},
                observed(third, verified, why),
            )
        )
        failures += 0 if (third.get("verdict") == "ALLOW" and verified) else 1

        # RP-4: the same execution id with different content is still a replay.
        reused = copy.deepcopy(fresh)
        reused["request"]["proposal"]["arguments"]["setpoint_c"] = 19.0
        reused["request"]["premises"]["writes"][0]["after"] = 19.0
        fourth = fixture.run_adapter(config, request=reused, extra_env=env)
        rows.append(
            row(
                "RP-4",
                "same execution_id reused with a different payload",
                {"verdict": "DENY", "reason_codes": ["REPLAY_DETECTED"]},
                observed(fourth),
            )
        )
        failures += 0 if replay_detected(fourth) else 1

        # RP-5: once the entry is older than the freshness window it may be used again.
        with sqlite3.connect(cache) as connection:
            found = connection.execute(
                "SELECT execution_id FROM executions WHERE execution_id LIKE 'sha256:%'"
            ).fetchone()
            if found is None:
                raise RuntimeError("the derived execution_id is missing from the replay cache")
            connection.execute(
                "UPDATE executions SET seen_at = ? WHERE execution_id = ?",
                (int(time.time()) - WINDOW_SECS - 1, found[0]),
            )
        fifth = fixture.run_adapter(config, request=request, extra_env=env)
        verified, why = risk.receipt_check(fifth, key_hex)
        rows.append(
            row(
                "RP-5",
                "the same request after the freshness window has passed",
                {"verdict": "ALLOW", "receipt_verified": True},
                observed(fifth, verified, why),
            )
        )
        failures += 0 if (fifth.get("verdict") == "ALLOW" and verified) else 1

    record = {
        "schema": "nti.replay-cases/1",
        "version": VERSION,
        "engine": "ube-foundation",
        "feature": "single-use execution_id",
        "cache": "sqlite",
        "cache_scope": "cross-process",
        "window_secs": WINDOW_SECS,
        "evaluated_at": risk.NOW,
        "rows": rows,
        "failures": failures,
    }
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(record, indent=2) + "\n")

    for entry in rows:
        seen = entry["observed"]
        detail = seen.get("reasons") and seen["reasons"][0] or ""
        print(f"{entry['id']:5} {seen.get('verdict'):6} {detail}")
    print(f"\n{len(rows) - failures} of {len(rows)} cases match; run file: {out}")
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
