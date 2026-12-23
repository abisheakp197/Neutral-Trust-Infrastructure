"""Run every vector through every verifier of its format, and report.

Three things can go wrong, and they are reported separately because they call for
different actions:

    mismatch        a verifier disagreed with the answer the vector documents
    disagreement    two verifiers of the same format disagreed with each other
    gap             a format has one verifier, so nothing here is corroborated

A single verifier cannot be wrong about its own format in a way this suite can
see. Saying so out loud is the point of the third line.
"""

from __future__ import annotations

import json
import os

from .adapters import ACCEPT, REJECT, UNSUPPORTED, by_format, registry

MISMATCH = "mismatch"
DISAGREEMENT = "disagreement"
GAP = "gap"


def load_vectors(directory):
    vectors = []
    for name in sorted(os.listdir(directory)):
        if not name.endswith(".json"):
            continue
        with open(os.path.join(directory, name), encoding="utf-8") as handle:
            document = json.load(handle)
        if not isinstance(document, dict) or "format" not in document or "expect" not in document:
            raise ValueError(f"{name}: a vector needs `format` and `expect`")
        document.setdefault("name", name[: -len(".json")])
        vectors.append(document)
    return vectors


def run(vectors, adapters=None):
    grouped = by_format(adapters if adapters is not None else registry())
    rows = []
    findings = {MISMATCH: [], DISAGREEMENT: [], GAP: []}
    formats_seen: dict[str, int] = {}
    coverage: dict[str, dict[str, set]] = {}

    for vector in vectors:
        fmt = vector["format"]
        expect = vector["expect"]
        context = vector.get("context") or {}
        results = {}
        for adapter in grouped.get(fmt, []):
            outcome = adapter.verify(vector.get("document", vector), context)
            results[adapter.name] = outcome.to_dict()
        rows.append({"format": fmt, "vector": vector["name"], "expect": expect, "results": results})
        formats_seen[fmt] = formats_seen.get(fmt, 0) + 1

        decided = {name: result["verdict"] for name, result in results.items()
                   if result["verdict"] != UNSUPPORTED}
        seen = coverage.setdefault(fmt, {"decided": set(), "unsupported": set()})
        for name, result in results.items():
            seen["unsupported" if result["verdict"] == UNSUPPORTED else "decided"].add(name)
        for name, outcome in decided.items():
            if outcome != expect:
                findings[MISMATCH].append(
                    {
                        "format": fmt,
                        "vector": vector["name"],
                        "verifier": name,
                        "expected": expect,
                        "got": outcome,
                        "reasons": results[name]["reasons"],
                    }
                )
        if len(set(decided.values())) > 1:
            findings[DISAGREEMENT].append(
                {"format": fmt, "vector": vector["name"], "verdicts": decided}
            )

    for fmt, count in sorted(formats_seen.items()):
        known = [adapter.name for adapter in grouped.get(fmt, [])]
        decided = sorted(coverage.get(fmt, {}).get("decided", set()))
        missing = sorted(coverage.get(fmt, {}).get("unsupported", set()))
        if not known:
            findings[GAP].append(
                {"format": fmt, "vectors": count, "verifier": None, "missing": [],
                 "why": "no verifier is registered for this format, so nothing was checked"}
            )
        elif len(decided) < 2:
            why = "one verifier and no second opinion" if len(decided) == 1 else "no verifier was able to run"
            if missing:
                why = f"{why} ({', '.join(missing)} not installed)"
            findings[GAP].append(
                {"format": fmt, "vectors": count, "verifier": decided[0] if decided else None,
                 "missing": missing, "why": why}
            )

    return {
        "verdict": _verdict(findings),
        "vectors": len(vectors),
        "formats": len(formats_seen),
        "rows": rows,
        "findings": findings,
    }


def _verdict(findings):
    if findings[MISMATCH] or findings[DISAGREEMENT]:
        return "problems"
    if findings[GAP]:
        return "gaps"
    return "clean"


def exit_code(report, fail_on_gap=False):
    """0 clean, 1 a verifier disagreed with a documented answer, 2 a gap made fatal.

    A gap is not a failure: one verifier for a format is the normal case, and a
    suite that went red for it would be switched off within a week. `--fail-on-gap`
    exists for the week before a format ships, when a second opinion is required.
    """
    if report["findings"][MISMATCH] or report["findings"][DISAGREEMENT]:
        return 1
    if fail_on_gap and report["findings"][GAP]:
        return 2
    return 0


def render(report, stream):
    print(f"verdict: {report['verdict']}  vectors: {report['vectors']}  formats: {report['formats']}",
          file=stream)
    for fmt in sorted({row["format"] for row in report["rows"]}):
        names = []
        for row in report["rows"]:
            if row["format"] == fmt:
                names = list(row["results"])
                break
        classes = {
            (row["results"][name]["algorithm"], row["results"][name]["quantum_safe"])
            for row in report["rows"] if row["format"] == fmt
            for name in row["results"] if row["results"][name]["verdict"] != "unsupported"
        }
        spelled = ", ".join(
            f"{algorithm or 'unknown'}{' (post-quantum)' if safe else ''}" for algorithm, safe in sorted(classes, key=str)
        )
        print(f"\n{fmt}  [{spelled or 'no verifier ran'}]", file=stream)
        header = "  vector".ljust(38) + "expect".ljust(12) + "".join(name.ljust(16) for name in names)
        print(header, file=stream)
        for row in report["rows"]:
            if row["format"] != fmt:
                continue
            cells = "".join(str(row["results"].get(name, {}).get("verdict", "-")).ljust(16) for name in names)
            print("  " + row["vector"][:34].ljust(36) + row["expect"].ljust(12) + cells, file=stream)
    for kind in (MISMATCH, DISAGREEMENT, GAP):
        items = report["findings"][kind]
        if not items:
            continue
        print(f"\n{kind}: {len(items)}", file=stream)
        for item in items:
            if kind == GAP:
                print(f"  {item['format']}: {item['why']}", file=stream)
            elif kind == DISAGREEMENT:
                spelled = ", ".join(f"{name}={value}" for name, value in item["verdicts"].items())
                print(f"  {item['format']}/{item['vector']}: {spelled}", file=stream)
            else:
                print(f"  {item['format']}/{item['vector']}: {item['verifier']} said {item['got']}, "
                      f"expected {item['expected']} ({'; '.join(item['reasons'])})", file=stream)
