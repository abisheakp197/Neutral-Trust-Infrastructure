"""Inclusion-proof ordering matrix: Python and TypeScript, on one real anchor.

    python proof_matrix.py            # human-readable table
    python proof_matrix.py --json     # machine-readable, written beside this file

The anchor under test is the one in `interop/wimse-v3/receipts/receipt-v3-clean.json`
(leaf_index 3 of 4, two-entry path). Variants are derived from those exact bytes, so
"reversed" means exactly the two entries in the other order.

A third column, `lenient`, is not an implementation that exists: it is the reading a
verifier falls into when it treats the proof as an unordered set of siblings and tries
both orientations. It is here to show what the format's silence costs, not to accuse
anybody.
"""

from __future__ import annotations

import json
import pathlib
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "packages" / "nti-conformance" / "src"))

from nti_conformance.canonical import (  # noqa: E402
    canonical_bytes,
    leaf_digest,
    node_digest,
    sha256_hex,
    verify_inclusion,
)

RECEIPT = ROOT / "interop" / "wimse-v3" / "receipts" / "receipt-v3-clean.json"
TS = ROOT / "packages" / "nti-verify-ts"


def lenient_verify(leaf_hex: str, index: int, tree_size: int, path: list[str], root_hex: str) -> bool:
    """What a verifier does when it cannot tell which side a sibling is on.

    Orientation is taken from `index` when an entry is consumed, and both orders are
    tried at each level; a path that reconstructs the head under either reading is
    accepted. This is the lenient reading, written out so the cost is visible.
    """
    if index < 0 or index >= tree_size:
        return False

    def walk(node: bytes, i: int, n: int, remaining: list[str]) -> bool:
        if n == 1:
            return not remaining and node.hex() == root_hex
        if not remaining:
            return False
        sibling = bytes.fromhex(remaining[0])
        rest = remaining[1:]
        for candidate in (node_digest(sibling, node), node_digest(node, sibling)):
            if walk(candidate, i // 2, (n + 1) // 2, rest):
                return True
        return False

    return walk(leaf_digest(leaf_hex), index, tree_size, path)


def variants(anchor: dict) -> dict[str, dict]:
    path = list(anchor["inclusion_path"])
    base = {
        "leaf": anchor["leaf"],
        "index": anchor["leaf_index"],
        "tree_size": anchor["tree_size"],
        "path": path,
        "root": anchor["tree_head"],
    }
    single_field = dict(anchor["leaf"])
    single_field["global_sequence"] = single_field["global_sequence"] + 1
    return {
        "honest": base,
        "reversed path": {**base, "path": list(reversed(path))},
        "entries swapped at one level": {**base, "path": [path[1], path[0]]},
        "last entry dropped": {**base, "path": path[:-1]},
        "first entry repeated": {**base, "path": [path[0], *path]},
        "extra entry appended": {**base, "path": [*path, path[0]]},
        "leaf_index 2, same path": {**base, "index": 2},
        "leaf_index 0, same path": {**base, "index": 0},
        "tree_size 5, same path": {**base, "tree_size": 5},
        "leaf changed by one field": {
            **base,
            "leaf": single_field,
            "leaf_hex_override": sha256_hex(canonical_bytes(single_field)),
        },
    }


def python_results(cases: dict[str, dict]) -> dict[str, bool]:
    out = {}
    for name, case in cases.items():
        leaf_hex = case.get("leaf_hex_override") or sha256_hex(canonical_bytes(case["leaf"]))
        out[name] = bool(verify_inclusion(leaf_hex, case["index"], case["tree_size"], case["path"], case["root"]))
    return out


def typescript_results(cases: dict[str, dict]) -> dict[str, bool]:
    payload = {
        name: {
            "leafHex": case.get("leaf_hex_override") or sha256_hex(canonical_bytes(case["leaf"])),
            "index": case["index"],
            "treeSize": case["tree_size"],
            "path": case["path"],
            "root": case["root"],
        }
        for name, case in cases.items()
    }
    script = (
        "import { verifyInclusion } from './dist/merkle.js';\n"
        "const cases = JSON.parse(process.argv[1]);\n"
        "const out = {};\n"
        "for (const [name, c] of Object.entries(cases)) {\n"
        "  out[name] = verifyInclusion(c.leafHex, c.index, c.treeSize, c.path, c.root);\n"
        "}\n"
        "console.log(JSON.stringify(out));\n"
    )
    completed = subprocess.run(
        ["node", "--input-type=module", "-e", script, json.dumps(payload)],
        capture_output=True, text=True, cwd=TS,
    )
    if completed.returncode != 0:
        raise SystemExit(f"node failed: {completed.stderr.strip()[:400]}")
    return json.loads(completed.stdout)


def main() -> int:
    anchor = json.loads(RECEIPT.read_text(encoding="utf-8"))["anchor"]
    cases = variants(anchor)
    py = python_results(cases)
    ts = typescript_results(cases)
    lenient = {
        name: lenient_verify(
            case.get("leaf_hex_override") or sha256_hex(canonical_bytes(case["leaf"])),
            case["index"], case["tree_size"], case["path"], case["root"],
        )
        for name, case in cases.items()
    }

    rows = []
    disagree = []
    for name in cases:
        if py[name] != ts[name]:
            disagree.append(name)
        rows.append({"case": name, "python": py[name], "typescript": ts[name], "lenient": lenient[name]})

    if "--json" in sys.argv:
        (HERE / "proof-matrix.json").write_text(
            json.dumps({"anchor_source": str(RECEIPT.relative_to(ROOT)), "rows": rows}, indent=1) + "\n"
        )
        (HERE / "negative-vector.json").write_text(json.dumps({
            "_comment": [
                "Inclusion-proof ordering vector for nti.wimse.interop/3 anchors.",
                "Each case states the bytes to feed a verifier and the verdict expected of a",
                "verifier that derives sibling orientation from leaf_index and tree_size, as",
                "nti-conformance and nti-verify-ts both do.",
                "The two index cases are the ones a verifier that infers orientation instead",
                "of deriving it will accept; that is the ambiguity this vector exists to catch.",
            ],
            "leaf_hex_rule": "sha256(canonical_json(anchor.leaf)) unless leaf_hex is given",
            "cases": [
                {
                    "case": row["case"],
                    "index": cases[row["case"]]["index"],
                    "tree_size": cases[row["case"]]["tree_size"],
                    "path": cases[row["case"]]["path"],
                    "head": cases[row["case"]]["root"],
                    "leaf_hex": (cases[row["case"]].get("leaf_hex_override")
                                 or sha256_hex(canonical_bytes(cases[row["case"]]["leaf"]))),
                    "expected": {"strict": row["python"], "lenient_would_accept": row["lenient"]},
                }
                for row in rows
            ],
        }, indent=1) + "\n")
    print(f"{'case':34} python  typescript  lenient")
    for row in rows:
        print(f"{row['case']:34} {str(row['python']):6} {str(row['typescript']):11} {str(row['lenient'])}")
    print()
    print(f"python and typescript disagree on: {disagree or 'nothing'}")
    accepted = [row["case"] for row in rows if row["lenient"] and row["case"] != "honest"]
    print(f"lenient reading accepts, besides the honest path: {accepted or 'nothing'}")
    return 0 if not disagree else 1


if __name__ == "__main__":
    raise SystemExit(main())
