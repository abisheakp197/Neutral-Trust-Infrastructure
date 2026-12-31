"""Run the MolTrust interoperability package and compare with the pinned answers.

    .venv/bin/python interop/moltrust/verify_cases.py                    # Python verifier
    .venv/bin/python interop/moltrust/verify_cases.py --verifier both    # Python and TypeScript

Three groups are run, and they answer different questions:

* `scenario` — the four questions this package prepares for the shared handover
  test, over one verifier history. Fixtures live in `scenario/`.
* `upstream` — the three verifier-ordering cases the receiver-side reviewers
  asked for, read from `interop/verifier-ordering/cases.json` and run against
  that package's fixtures. They are not copied here, so they cannot drift.
* `crosswalk` — a structural check of `crosswalk.json`: every case id published
  in MolTrust's `revocation-report-without-lookup-v1` fixture class has exactly
  one row, and every row names the NTI construct that answers the same question.

`--observe` prints what the implementations answer without comparing, which is
how a new case is pinned after its answer has been worked out from the rule.

Nothing here runs MolTrust's verifier, and nothing here reports a MolTrust
result. The comparison report is `REPORT-TEMPLATE.md`; it stays empty until the
collaborator runs the material and sends output back.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[1]
CASES = HERE / "cases.json"
CROSSWALK = HERE / "crosswalk.json"
TS_CLI = ROOT / "packages" / "nti-verify-ts" / "dist" / "cli.js"
UPSTREAM = HERE.parent / "verifier-ordering"
UPSTREAM_CASES = UPSTREAM / "cases.json"

# The three receiver-side cases the reviewers asked for, by the ids they carry in
# the upstream package. A/B/C in the vocabulary of
# `packages/nti-conformance/tests/test_revocation_ordering.py`.
UPSTREAM_IDS = (
    "revocation-before-decision",
    "decision-before-revocation",
    "no-verifier-evidence",
)

# Every case id in MolTrust's fixture class at the pinned commit. The list is
# repeated here on purpose: the crosswalk check must fail when upstream grows a
# case we have not mapped, and it cannot do that by reading upstream's list.
AAE_CASE_IDS = ("R01", "R02", "R03", "C01", "C02", "C03", "C04")


def load(path: pathlib.Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def run_case(case: dict, root: pathlib.Path, verifier: str = "python") -> dict:
    if verifier == "typescript":
        command = ["node", str(TS_CLI), str(root / case["receipt"]), "--key", str(root / case["key"]), "--json"]
    else:
        command = [
            sys.executable,
            "-m",
            "nti_conformance.cli",
            "--receipt",
            str(root / case["receipt"]),
            "--public-key",
            str(root / case["key"]),
            "--json",
        ]
    command += [str(root / argument) if argument.endswith(".json") else argument for argument in case.get("args") or []]
    completed = subprocess.run(command, capture_output=True, text=True, cwd=root)
    if completed.returncode not in (0, 1, 2):
        return {"error": completed.stderr.strip() or f"exit {completed.returncode}"}
    report = json.loads(completed.stdout)
    claims = report.get("claims") or {}
    dimensions = claims.get("dimensions") or {}
    return {
        "verdict": report.get("final_verdict") or report.get("verdict"),
        "exit": completed.returncode,
        "dimensions": {name: (dimensions.get(name) or {}).get("state") for name in case["dimensions"]},
        "authorized_execution": claims.get("authorized_execution"),
        "revocation_application": claims.get("revocation_application"),
        "basis": (dimensions.get("revocation_status") or {}).get("basis", ""),
    }


def disagreements(case: dict, observed: dict) -> list[str]:
    if "error" in observed:
        return [f"the verifier did not produce a report: {observed['error']}"]
    found = []
    if observed["verdict"] != case["verdict"]:
        found.append(f"verdict: expected {case['verdict']!r}, got {observed['verdict']!r}")
    if observed["exit"] != case["exit"]:
        found.append(f"exit: expected {case['exit']}, got {observed['exit']}")
    if "authorized_execution" in case and observed["authorized_execution"] != case["authorized_execution"]:
        found.append(
            f"authorized_execution: expected {case['authorized_execution']!r}, "
            f"got {observed['authorized_execution']!r}"
        )
    for name, expected in case["dimensions"].items():
        if observed["dimensions"].get(name) != expected:
            found.append(f"{name}: expected {expected!r}, got {observed['dimensions'].get(name)!r}")
    return found


def selected() -> list[tuple[str, str, dict, pathlib.Path]]:
    """(group, name, case, fixture root) for every case this package runs."""
    rows: list[tuple[str, str, dict, pathlib.Path]] = []
    for name, case in load(CASES).items():
        if name.startswith("_"):
            continue
        rows.append(("scenario", name, case, HERE))
    upstream = load(UPSTREAM_CASES)
    for name in UPSTREAM_IDS:
        if name not in upstream:
            raise SystemExit(f"{UPSTREAM_CASES}: {name} is not a case in the upstream package")
        rows.append(("upstream", name, upstream[name], UPSTREAM))
    return rows


def check_crosswalk() -> list[str]:
    document = load(CROSSWALK)
    rows = document.get("cases") or {}
    problems: list[str] = []
    missing = [case for case in AAE_CASE_IDS if case not in rows]
    extra = [case for case in rows if case not in AAE_CASE_IDS]
    if missing:
        problems.append(f"no crosswalk row for AAE case(s) {', '.join(missing)}")
    if extra:
        problems.append(f"crosswalk row(s) for case(s) not in the fixture class: {', '.join(extra)}")
    for case, row in sorted(rows.items()):
        if not row.get("aae_question"):
            problems.append(f"{case}: no aae_question")
        if not row.get("nti_construct"):
            problems.append(f"{case}: no nti_construct")
        if row.get("nti_agrees") is None:
            problems.append(f"{case}: nti_agrees is not stated")
        for field in ("aae_expected", "nti_expected"):
            if field not in row:
                problems.append(f"{case}: {field} is absent")
    return problems


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    parser.add_argument("--observe", action="store_true", help="print answers without comparing them")
    parser.add_argument(
        "--verifier", choices=("python", "typescript", "both"), default="python", help="which implementation"
    )
    parser.add_argument("--skip-crosswalk", action="store_true", help="do not check crosswalk.json")
    args = parser.parse_args(argv)

    verifiers = ("python", "typescript") if args.verifier == "both" else (args.verifier,)
    rows = []
    bad = 0
    for group, name, case, root in selected():
        answers = {verifier: run_case(case, root, verifier) for verifier in verifiers}
        if args.observe:
            rows.append({"group": group, "name": name, "observed": answers})
            continue
        found: list[str] = []
        for verifier, observed in answers.items():
            found.extend(f"{verifier}: {problem}" for problem in disagreements(case, observed))
        if len(verifiers) > 1 and len({o.get("verdict") for o in answers.values()}) > 1:
            found.append(
                "the two implementations disagree: "
                + ", ".join(f"{verifier}={o.get('verdict')}" for verifier, o in answers.items())
            )
        rows.append({"group": group, "name": name, "ok": not found, "problems": found,
                     "observed": answers[verifiers[0]]})
        if found:
            bad += 1

    crosswalk_problems = [] if (args.skip_crosswalk or args.observe) else check_crosswalk()

    if args.json:
        print(json.dumps({"cases": rows, "crosswalk": crosswalk_problems}, indent=2))
    elif args.observe:
        for row in rows:
            for verifier, observed in row["observed"].items():
                if "error" in observed:
                    print(f"  {row['group']:9} {row['name']:52} {verifier:10} ERROR {observed['error']}")
                    continue
                print(
                    f"  {row['group']:9} {row['name']:52} {verifier:10} {observed['verdict']:13} "
                    f"exit {observed['exit']} {observed['dimensions']} ae={observed['authorized_execution']} "
                    f"order={(observed['revocation_application'] or {}).get('order')}"
                )
    else:
        group = None
        for row in rows:
            if row["group"] != group:
                group = row["group"]
                print(f"[{group}]")
            mark = "ok  " if row["ok"] else "FAIL"
            print(
                f"  {mark} {row['name']:52} {row['observed'].get('verdict', '?'):13} "
                f"exit {row['observed'].get('exit', '?')}"
            )
            for problem in row["problems"]:
                print(f"         {problem}")
        if crosswalk_problems:
            print("[crosswalk]")
            for problem in crosswalk_problems:
                print(f"  FAIL {problem}")
        else:
            print(f"[crosswalk] every case in the fixture class is mapped")
        print(f"{len(rows) - bad}/{len(rows)} cases as expected")
    return 0 if (bad == 0 and not crosswalk_problems) or args.observe else 1


if __name__ == "__main__":
    raise SystemExit(main())
