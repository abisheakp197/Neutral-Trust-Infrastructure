"""Differential fuzzing of the two authorization evaluators.

A second implementation is evidence only if it is run against inputs nobody wrote
by hand. This script builds random receipts from the same builders the vectors
use -- random scopes, chains, statements, keyrings, policies and admission
policies -- runs both the Python and the TypeScript verifier over each one, and
compares the verdict, the exit code, the authorized-execution answer and the
state of every dimension.

    python tools/fuzz/differential_authorization.py --cases 120 --seed 20261215

A disagreement is a finding: one of the two is wrong, or the rule set does not
say what to do and both made up an answer. The script writes every case it built
to the output directory so a disagreement can be replayed byte for byte, and the
seed reproduces the whole run.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import random
import shutil
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "vectors"))
sys.path.insert(0, str(ROOT / "packages" / "nti-conformance" / "src"))

import make_authorization_v7_vectors as V  # noqa: E402
from nti_conformance.canonical import canonical_bytes, sha256_hex  # noqa: E402

NODE = ROOT / "packages" / "nti-verify-ts" / "dist" / "cli.js"
PYTHON = [sys.executable, "-m", "nti_conformance.cli"]
PYTHONPATH = str(ROOT / "packages" / "nti-conformance" / "src")

CAPABILITIES = ["reports:read", "transfers:write", "ドキュメント:読み取り", "reports:*", ""]
BOUNDS = [100, 400, 5000, 400.5, "5000", True, None]
POLICIES = ["authority-at-signing", "authority-at-execution", "authority-at-acceptance"]
PRINCIPALS = [V.ACTOR, V.OPS, "org:example:finance", "agent:other@org:example", None]


def random_scope(rng: random.Random) -> dict:
    scope: dict = {}
    spelling = rng.choice(["capability", "capabilities", "both", "none"])
    if spelling in ("capability", "both"):
        scope["capability"] = rng.choice(CAPABILITIES)
    if spelling in ("capabilities", "both"):
        names = rng.sample([c for c in CAPABILITIES if c], k=rng.randint(1, 2))
        scope["capabilities"] = names
    for key in ("amount_max", "amount_min"):
        if rng.random() < 0.6:
            value = rng.choice(BOUNDS)
            if value is not None:
                scope[key] = value
    if rng.random() < 0.3:
        scope["region_one_of"] = rng.choice([["eu"], ["eu", "日本"], "eu"])
    return scope


def baseline(rng: random.Random) -> dict:
    """A case that is expected to pass, so a mutation has somewhere to start.

    A fuzzer over random incoherent inputs mostly compares two refusals. Starting
    from one coherent receipt and breaking one thing is what makes a disagreement
    mean "the two disagreed about this exact break" rather than "both refused".
    """
    policy_doc = V.policy()
    statement = V.snapshot()
    auth = V.authority(state_ref=V.snapshot_ref(statement), policy_doc=policy_doc)
    step = V.link(parent_id=auth["authorization_id"])
    parameters = {"amount": 400, "resource": "report:2027-q1"}
    document = V.receipt_(
        authority_block=auth,
        delegation=[step],
        capability="reports:read",
        parameters=parameters,
        payload=sha256_hex(canonical_bytes(parameters)),
    )
    return {
        "policy": policy_doc,
        "statements": [statement],
        "receipt": document,
        "parameters": parameters,
        "keyring": V.keyring_document((V.GATE_PK, V.GATE_SK), (V.OPS_PK, V.OPS_SK), (V.SPARE_PK, V.SPARE_SK)),
        "admission": V.admission(),
        "evaluate_at": None,
    }


def mutate(rng: random.Random, case: dict) -> str:
    """Break exactly one thing, semantically.

    A mutation here only writes fields. Nothing is signed and no identifier is
    computed, so a case is always coherent apart from the one defect it is named
    after: signatures are applied afterwards by `rebuild`. Editing a signed
    document without this step tests the tamper path in every case and the rule
    the mutation was aimed at in none of them.
    """
    receipt = case["receipt"]
    authority_block = receipt["authority"]
    action = receipt["action"]
    choice = rng.choice(
        [
            "none",
            "none",
            "none",
            "widen-link-amount",
            "widen-link-capability",
            "add-capability-spelling",
            "action-outside-scope",
            "script-unicode",
            "revoked-before-instant",
            "revoked-at-instant",
            "revoked-after-instant",
            "statement-stale",
            "statement-issued-before-instant",
            "statement-dropped",
            "statement-names-grant-unsigned",
            "statement-later-revocation",
            "statement-conflict",
            "keyring-identity-wrong",
            "keyring-key-dropped",
            "keyring-requires-identity",
            "policy-at-acceptance",
            "policy-at-signing",
            "policy-unknown-refuse",
            "policy-depth-zero",
            "policy-no-document",
            "actor-different",
            "actor-null",
            "chain-two-links",
            "chain-zero-links",
            "grant-subject-absent",
            "grant-authorizer-key-unknown",
            "parameter-not-a-number",
            "max-depth-arg",
            "evaluate-at-explicit",
        ]
    )
    if choice == "none":
        return choice
    if choice == "widen-link-amount":
        receipt["delegation"][0]["scope"]["amount_max"] = 99
    elif choice == "widen-link-capability":
        receipt["delegation"][0]["scope"]["capability"] = "transfers:write"
    elif choice == "add-capability-spelling":
        receipt["delegation"][0]["scope"] = {"capabilities": ["reports:read"], "amount_max": 1000}
    elif choice == "action-outside-scope":
        action["capability_id"] = "transfers:write"
    elif choice == "script-unicode":
        authority_block["scope"]["capability"] = "ドキュメント:読み取り"
        action["capability_id"] = "ドキュメント:読み取り"
    elif choice == "revoked-before-instant":
        case["statements"][0]["revoked_at"] = "2027-05-01T09:30:00Z"
    elif choice == "revoked-at-instant":
        case["statements"][0]["revoked_at"] = "2027-05-01T09:59:30Z"
    elif choice == "revoked-after-instant":
        case["statements"][0]["revoked_at"] = "2027-05-01T10:30:00Z"
    elif choice == "statement-stale":
        case["statements"][0]["next_update"] = "2027-05-01T09:30:00Z"
    elif choice == "statement-issued-before-instant":
        case["statements"][0]["issued_at"] = "2027-05-01T09:00:00Z"
    elif choice == "statement-dropped":
        case["statements"] = []
    elif choice == "statement-names-grant-unsigned":
        case["statements"][0] = {**case["statements"][0], "authorization_id": authority_block["authorization_id"]}
    elif choice == "statement-later-revocation":
        later = V.snapshot(revoked_at="2027-05-01T09:45:00Z", issued_at="2027-05-01T20:00:00Z")
        later = V.resign(
            V.GRANT_SK, {**later, "authorization_id": authority_block["authorization_id"]}, V.GRANT_ID
        )
        case["statements"] = [case["statements"][0], later]
    elif choice == "statement-conflict":
        rival = V.snapshot(revoked_at="2027-05-01T09:45:00Z")
        rival = V.resign(
            V.GRANT_SK, {**rival, "authorization_id": authority_block["authorization_id"]}, V.GRANT_ID
        )
        case["statements"] = [case["statements"][0], rival]
    elif choice == "keyring-identity-wrong":
        case["keyring"]["keys"].append(
            {"key_id": V.OPS_ID, "public_key": V.OPS_PK.hex(), "identity": "org:example:elsewhere"}
        )
    elif choice == "keyring-key-dropped":
        case["keyring"]["keys"] = [entry for entry in case["keyring"]["keys"] if entry["key_id"] != V.OPS_ID]
    elif choice == "keyring-requires-identity":
        case["admission"]["require_key_identity"] = True
    elif choice == "policy-at-acceptance":
        case["policy"]["evaluate_authority_at"] = "authority-at-acceptance"
        authority_block["policy"] = V.policy_block_for(case["policy"])
    elif choice == "policy-at-signing":
        case["policy"]["evaluate_authority_at"] = "authority-at-signing"
        authority_block["policy"] = V.policy_block_for(case["policy"])
    elif choice == "policy-unknown-refuse":
        case["policy"]["unknown_scope_constraint"] = "refuse"
        authority_block["scope"]["region_one_of"] = ["eu", "日本"]
    elif choice == "policy-depth-zero":
        case["policy"]["max_delegation_depth"] = 0
        authority_block["policy"] = V.policy_block_for(case["policy"])
    elif choice == "policy-no-document":
        case["policy"] = None
    elif choice == "actor-different":
        action["actor"] = "agent:other@org:example"
    elif choice == "actor-null":
        action["actor"] = None
    elif choice == "chain-two-links":
        second = {
            "schema": "nti.delegation/1",
            "parent_authorization_id": receipt["delegation"][0]["delegation_id"],
            "issuer_id": receipt["delegation"][0]["subject_id"],
            "issuer_key_id": V.OPS_ID,
            "subject_id": action["actor"],
            "scope": {"capability": "reports:read", "amount_max": 200},
            "issued_at": "2027-05-01T09:10:00Z",
            "expires_at": "2027-05-01T15:00:00Z",
        }
        receipt["delegation"].append(second)
    elif choice == "chain-zero-links":
        receipt["delegation"] = []
        authority_block["subject_id"] = action["actor"]
    elif choice == "grant-subject-absent":
        authority_block.pop("subject_id", None)
    elif choice == "grant-authorizer-key-unknown":
        authority_block["authorizer_key_id"] = V.SPARE_ID
    elif choice == "parameter-not-a-number":
        action["parameters"]["amount"] = "400"
    elif choice == "max-depth-arg":
        case["max_depth"] = 0
    elif choice == "evaluate-at-explicit":
        case["evaluate_at"] = rng.choice(
            ["2027-05-01T09:59:30Z", "2027-05-01T08:00:00Z", "2027-05-01T10:30:00Z", "nonsense"]
        )
    return choice


def rebuild(case: dict) -> None:
    """Sign and address everything the mutation left coherent.

    The grant is re-addressed and re-signed, every link is re-addressed against
    the grant or link above it and re-signed, and the receipt is rebuilt so its
    Merkle root covers the result. What the mutation broke stays broken; what it
    did not touch ends up exactly as coherent as the baseline.
    """
    receipt = case["receipt"]
    authority_block = {key: value for key, value in receipt["authority"].items() if key != "signature"}
    statements = [
        V.resign(V.GRANT_SK, statement, V.GRANT_ID)
        if isinstance(statement, dict) and "signature" in statement
        else statement
        for statement in case["statements"]
    ]
    case["statements"] = statements
    if statements and "authorization_id" not in statements[0]:
        authority_block["revocation_ref"] = V.snapshot_ref(statements[0])
    authority_block["authorization_id"] = V.grants.named_id(authority_block, "authorization_id")
    authority_block["signature"] = {
        "alg": V.ALG,
        "key_id": V.GRANT_ID,
        "value": V.sign(V.GRANT_SK, authority_block),
    }
    delegation = []
    parent = authority_block["authorization_id"]
    for step in receipt["delegation"]:
        body = {key: value for key, value in step.items() if key not in ("signature", "delegation_id")}
        body["parent_authorization_id"] = parent
        body["delegation_id"] = V.grants.named_id(body, "delegation_id")
        body["signature"] = {"alg": V.ALG, "key_id": V.OPS_ID, "value": V.sign(V.OPS_SK, body)}
        delegation.append(body)
        parent = body["delegation_id"]

    action = receipt["action"]
    case["receipt"] = V.receipt_(
        authority_block=authority_block,
        delegation=delegation,
        capability=action["capability_id"],
        parameters=action["parameters"],
        payload=action["payload_hash"],
        decision=receipt["decision"],
        actor=action.get("actor"),
    )


def write_mutated(rng: random.Random, directory: pathlib.Path) -> dict:
    """One coherent receipt with one thing broken."""
    case = baseline(rng)
    label = mutate(rng, case)
    rebuild(case)
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "receipt.pub").write_text(V.GATE_PK.hex() + "\n")
    documents = {
        "receipt.json": case["receipt"],
        "keyring.json": case["keyring"],
        "admission.json": case["admission"],
    }
    if case["policy"] is not None:
        documents["policy.json"] = case["policy"]
    for name, content in documents.items():
        (directory / name).write_text(json.dumps(content, indent=1, sort_keys=True) + "\n")
    for index, statement in enumerate(case["statements"]):
        (directory / f"authority-state-{index}.json").write_text(
            json.dumps(statement, indent=1, sort_keys=True) + "\n"
        )
    args = [
        "--receipt", str(directory / "receipt.json"),
        "--public-key", str(directory / "receipt.pub"),
        "--keyring", str(directory / "keyring.json"),
        "--admission", str(directory / "admission.json"),
        "--signer-key-id", V.GATE_ID,
        "--require-authorized-execution",
    ]
    if case["policy"] is not None:
        args += ["--policy-file", str(directory / "policy.json")]
    for index in range(len(case["statements"])):
        args += ["--authority-state", str(directory / f"authority-state-{index}.json")]
    if case.get("max_depth") is not None:
        args += ["--max-delegation-depth", str(case["max_depth"])]
    if case.get("evaluate_at") is not None:
        args += ["--evaluate-at", case["evaluate_at"]]
    return {"args": args, "mutation": label, "statements": len(case["statements"])}


def build_case(rng: random.Random, directory: pathlib.Path) -> dict:
    policy_doc = V.policy(
        evaluate_authority_at=rng.choice(POLICIES),
        require_delegation_attestation=rng.random() < 0.5,
        max_delegation_depth=rng.choice([0, 1, 4]),
        unknown_scope_constraint=rng.choice(["report", "refuse"]),
    )
    statements = []
    with_state = rng.random() < 0.8
    for _ in range(rng.choice([0, 1, 1, 2])):
        revoked = rng.choice([None, None, "2027-05-01T09:00:00Z", "2027-05-01T09:59:30Z", "2027-05-01T10:30:00Z"])
        document = V.snapshot(
            revoked_at=revoked,
            issued_at=rng.choice(["2027-05-01T18:00:00Z", "2027-05-01T10:00:00Z"]),
            next_update=rng.choice([None, None, "2027-05-01T09:30:00Z", "2027-05-01T23:00:00Z"]),
        )
        statements.append(document)

    reference = None
    if statements and rng.random() < 0.6:
        reference = V.snapshot_ref(statements[0])
    else:
        reference = "sha256:" + sha256_hex(b"a statement nobody sent")
    if rng.random() < 0.2:
        reference = None

    auth = V.authority(
        scope=random_scope(rng),
        subject_id=rng.choice([V.OPS, V.OPS, V.ACTOR]),
        state_ref=reference,
        policy_doc=policy_doc,
    )
    statements = [
        V.resign(V.GRANT_SK, {**document, "authorization_id": auth["authorization_id"]}, V.GRANT_ID)
        if rng.random() < 0.5 else document
        for document in statements
    ]

    chain = []
    parent = auth["authorization_id"]
    for index in range(rng.choice([0, 1, 1, 2, 3])):
        step = V.link(
            parent_id=parent,
            subject_id=V.ACTOR if index == 0 else rng.choice([V.ACTOR, "agent:two@org:example"]),
            scope=random_scope(rng),
            issued_at="2027-05-01T09:05:00Z",
            expires_at=rng.choice(["2027-05-01T16:00:00Z", "2027-05-01T18:00:00Z"]),
        )
        chain.append(step)
        parent = step["delegation_id"]

    capability = rng.choice(CAPABILITIES) or "reports:read"
    parameters = {"amount": rng.choice([100, 400, 400.5, 5001, "400"]), "resource": "report:2027-q1"}
    document = V.receipt_(
        authority_block=auth,
        delegation=chain,
        capability=capability,
        parameters=parameters,
        payload=sha256_hex(canonical_bytes(parameters)),
        actor=rng.choice(PRINCIPALS),
    )

    keyring = V.keyring_document((V.GATE_PK, V.GATE_SK), (V.OPS_PK, V.OPS_SK), (V.SPARE_PK, V.SPARE_SK))
    for entry in keyring["keys"]:
        roll = rng.random()
        if roll < 0.4:
            entry["identity"] = rng.choice([V.OPS, V.AUTHORIZER, "org:example:elsewhere"])
        elif roll < 0.5:
            keyring["keys"].remove(entry)
            break

    admission_doc = V.admission(required_policy=None)
    if rng.random() < 0.2:
        admission_doc["require_key_identity"] = True

    files = {
        "receipt.json": document,
        "keyring.json": keyring,
        "policy.json": policy_doc,
        "admission.json": admission_doc,
    }
    directory.mkdir(parents=True, exist_ok=True)
    for name, content in files.items():
        (directory / name).write_text(json.dumps(content, indent=1, sort_keys=True) + "\n")
    (directory / "receipt.pub").write_text(V.GATE_PK.hex() + "\n")
    for index, statement in enumerate(statements):
        (directory / f"authority-state-{index}.json").write_text(
            json.dumps(statement, indent=1, sort_keys=True) + "\n"
        )

    args = [
        "--receipt", str(directory / "receipt.json"),
        "--public-key", str(directory / "receipt.pub"),
        "--keyring", str(directory / "keyring.json"),
        "--policy-file", str(directory / "policy.json"),
        "--admission", str(directory / "admission.json"),
        "--signer-key-id", V.GATE_ID,
        "--require-authorized-execution",
    ]
    for index in range(len(statements)):
        args += ["--authority-state", str(directory / f"authority-state-{index}.json")]
    evaluate_at = rng.choice([None, None, "2027-05-01T09:59:30Z", "2027-05-01T09:00:00Z", "not-a-time"])
    if evaluate_at is not None:
        args += ["--evaluate-at", evaluate_at]
    return {"args": args, "statements": len(statements), "with_state": with_state}


def run_python(args: list[str]) -> tuple[int, dict | None]:
    completed = subprocess.run(
        [*PYTHON, *args, "--json"],
        capture_output=True,
        text=True,
        env={"PATH": "/usr/bin:/bin", "PYTHONPATH": PYTHONPATH, "PYTHONHASHSEED": "0"},
        timeout=300,
    )
    return completed.returncode, _last_json(completed.stdout)


def run_node(args: list[str]) -> tuple[int, dict | None]:
    """The Node CLI takes the receipt positionally and calls the gate key --key."""
    positional: list[str] = []
    mapped: list[str] = []
    index = 0
    while index < len(args):
        item = args[index]
        if item in ("--receipt", "--public-key"):
            target = args[index + 1]
            if item == "--receipt":
                positional.append(target)
            else:
                mapped += ["--key", target]
            index += 2
            continue
        mapped.append(item)
        index += 1
    completed = subprocess.run(
        ["node", str(NODE), *positional, *mapped, "--json"], capture_output=True, text=True, timeout=300
    )
    return completed.returncode, _last_json(completed.stdout)


def _last_json(text: str) -> dict | None:
    """The report, whether the CLI printed it on one line or pretty-printed it.

    The two CLIs differ here and both are right: Python emits one compact line
    and Node asks `JSON.stringify` for indentation. Only the outermost object
    starts at column zero in the pretty form, so the first such line is the one
    to parse.
    """
    lines = text.splitlines()
    for index, line in enumerate(lines):
        if line.startswith("{"):
            try:
                return json.loads("\n".join(lines[index:]))
            except json.JSONDecodeError:
                continue
    return None


def compare(python_result, node_result) -> str | None:
    py_code, py = python_result
    node_code, node = node_result
    if py is None and node is None:
        # A usage error prints to stderr and no report on stdout. Both agreeing
        # that the command line was wrong is agreement, not a finding.
        if py_code != node_code:
            return f"neither printed a report and the exits differ: python={py_code} node={node_code}"
        return None
    if py is None or node is None:
        return (
            f"only one printed a report: python={py_code} json={py is not None}, "
            f"node={node_code} json={node is not None}"
        )
    if py_code != node_code:
        return f"exit differs: python={py_code} node={node_code}"
    if py["final_verdict"] != node["verdict"]:
        return f"verdict differs: python={py['final_verdict']} node={node['verdict']}"
    if sorted(py.get("reasons") or []) != sorted(node.get("reasons") or []):
        return f"reasons differ: python={py.get('reasons')} node={node.get('reasons')}"
    if py["claims"]["authorized_execution"] != node["claims"]["authorized_execution"]:
        return (
            "authorized_execution differs: "
            f"python={py['claims']['authorized_execution']} node={node['claims']['authorized_execution']}"
        )
    for name in py["claims"]["rule_set"]:
        left = py["claims"]["dimensions"][name]["state"]
        right = node["claims"]["dimensions"][name]["state"]
        if left != right:
            return f"{name} differs: python={left} node={right}"
    return None


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--cases", type=int, default=60)
    parser.add_argument("--seed", type=int, default=20261215)
    parser.add_argument("--out", default=str(ROOT / "interop" / "differential-fuzz" / "last-run"))
    parser.add_argument("--keep", action="store_true", help="keep every fixture, not only disagreements")
    options = parser.parse_args()

    rng = random.Random(options.seed)
    out = pathlib.Path(options.out)
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)
    disagreements = []
    compared = 0
    verdicts: dict[str, int] = {}
    by_mutation: dict[str, dict[str, int]] = {}
    work = pathlib.Path(tempfile.mkdtemp(prefix="nti-fuzz-"))
    try:
        for index in range(options.cases):
            case_dir = work / f"case-{index:04d}"
            if rng.random() < 0.75:
                built = write_mutated(rng, case_dir)
            else:
                built = build_case(rng, case_dir)
            python_result = run_python(built["args"])
            node_result = run_node(built["args"])
            compared += 1
            verdict = python_result[1]["final_verdict"] if python_result[1] else "no-report"
            verdicts[verdict] = verdicts.get(verdict, 0) + 1
            label = built.get("mutation", "fully-random")
            by_mutation.setdefault(label, {})
            by_mutation[label][verdict] = by_mutation[label].get(verdict, 0) + 1
            difference = compare(python_result, node_result)
            if difference is not None:
                disagreements.append(
                    {
                        "case": index,
                        "difference": difference,
                        "mutation": built.get("mutation", "fully-random"),
                        "statements": built["statements"],
                    }
                )
                shutil.copytree(case_dir, out / f"case-{index:04d}")
            elif options.keep:
                shutil.copytree(case_dir, out / f"case-{index:04d}")
    finally:
        shutil.rmtree(work, ignore_errors=True)

    summary = {
        "seed": options.seed,
        "cases": compared,
        "disagreements": len(disagreements),
        "verdicts": verdicts,
        "by_mutation": by_mutation,
        "detail": disagreements,
    }
    (out / "summary.json").write_text(json.dumps(summary, indent=1, sort_keys=True) + "\n")
    print(json.dumps(summary, indent=1, sort_keys=True))
    return 0 if not disagreements else 1


if __name__ == "__main__":
    raise SystemExit(main())
