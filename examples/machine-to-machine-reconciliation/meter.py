"""The independent meter: what was actually consumed, signed by someone else.

The meter is a separate operator with its own key. It sees the request id and a
measurement, and nothing else. That is what makes its record worth something: it
could not have been produced by the provider, and it is checked with the same
verifier the receipts use.

    python meter.py --scenario clean
    python meter.py --scenario short-delivery
"""

from __future__ import annotations

import argparse
import sys

import common

MEASURED_UNITS = {
    "clean": common.QUANTITY,
    "quantity-short": 1000,          # measured less than the provider claims
    "output-mismatch": common.QUANTITY,
    "dispute": 1000,
    "replayed-request": common.QUANTITY,
    # no-observation is deliberately absent: the meter did not report for it
}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="the independent meter")
    parser.add_argument("--scenario", default="all")
    args = parser.parse_args(argv)
    common.ensure_dirs()
    common.publish("meter-grid")
    key = common.load_or_create_key("meter-grid")

    names = list(MEASURED_UNITS) if args.scenario == "all" else [args.scenario]
    for name in names:
        # The meter learns the request id from the consumer's dispatch, not from
        # the provider's evidence: it measures the job, not the paperwork.
        request_path = common.ORDERS / f"{name}.request.json"
        request = common.read_json(request_path) if request_path.exists() else common.service_request()
        record = common.observation(key=key, request=request, units=MEASURED_UNITS[name])
        path = common.write_json(common.EVIDENCE / f"{name}.observation.json", record)
        print(f"{name}: measured {record['units_observed']} {common.UNIT} ({path.name})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
