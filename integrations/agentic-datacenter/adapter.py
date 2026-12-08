"""NTI as the authorization gate for Agentic-Datacenter.

Derived from `examples/command-gate/adapter.py` (MIT) in
agentic-datacenter/agentic-datacenter. The envelope handling, the answer
envelope, the outcome path and the receipt file are theirs; `decide()` is
replaced. Their starter decides from the premises it was handed. This one asks
NTI's TrustEngine and reports what it said.

The engine is the authority: it holds the grants, the pinned issuer keys and
the capability token's caveats. The premises this adapter still checks itself
are the ones NTI cannot see, because they are facts about the plant rather than
about authority: a write that does not parse, a bound the contract exceeds, a
premise that is false or unknown. Those are checked first so an unexecutable
or unestablished step is never put to the engine at all.

Configuration, all optional:

- ``ADC_NTI_POLICY``: JSON policy file, see ``policy_example()``.
- ``ADC_NTI_TOKEN_FILE``: JSON capability token to place in every request.
  Its caveats are what the engine enforces: expiry, risk ceiling, value limit.
- ``ADC_NTI_PARENT_FILE``: JSON parent token, or array of them, that the token
  above was delegated from. Without it the engine cannot resolve an ancestor
  and a chained token is denied ``ANCESTOR_MISSING``.
- ``ADC_NTI_CHAIN_POLICY``: ``required`` (default), ``if_declared`` or
  ``never``. See the note on status below; the default fails closed.
- ``ADC_NTI_ASSUME_PARENT_ACTIVE=1``: declare every registered parent active.
  This is an assumption, not a check, and it exists for a simulation that has
  no revocation service to ask. It is recorded in the receipt diagnostics as a
  status of ``active`` with a check attempted, so a reader can see what the
  decision rested on. Do not set it where a real status source exists.
- ``ADC_NTI_SIGNING_KEY_FILE``: ML-DSA-87 keypair JSON for receipts. Without
  it, decisions are still made but no PQ receipt is written.
- ``ADC_NTI_RECEIPTS_FILE``: where PQ-signed receipts are appended.
- ``ADC_NTI_MEASUREMENT``: the workload digest the caller read from the
  runtime. Actors bound to a workload are denied when it is missing.
- ``ADC_NTI_RISK_TIERS``: JSON object mapping ``premises.risk_tier`` to basis
  points, default ``{"low": 2500, "medium": 5000, "high": 8000}``.
- ``ADC_NTI_REPLAY_CACHE``: path to a SQLite file holding single-use execution
  ids. When set, every request is identified by its ``execution_id``/``nonce``
  or, absent one, by a SHA-256 of the canonical request. A second request with
  the same identity inside the freshness window is denied ``REPLAY_DETECTED``.
  The file makes the reservation survive the one-process-per-decision transport;
  unset disables the check.
- ``ADC_NTI_REPLAY_WINDOW_SECS``: the replay freshness window in seconds,
  default ``300``. An identity older than the window may be used again.

**Status under the default policy.** NTI 0.4.0 asks for an ancestor's status
under ``ChainPolicy::Required`` and treats "no answer" as ``Unknown``, which
denies. That is deliberate: a chain must not pass because nothing was checked.
A deployment therefore has to answer the question, and there are exactly two
honest ways to do it here: register what the site knows through
``token_status`` in the policy file, or state the assumption explicitly with
``ADC_NTI_ASSUME_PARENT_ACTIVE``. Silence denies, and the receipt says so.

**Where the status came from.** The engine can report that a status check was
attempted, but not whether anything was asked: the status is handed to it. Each
ancestor link in the diagnostics therefore carries ``status_source`` — one of
``policy_constant``, ``assumption``, ``none`` or ``not_attempted`` — so a
reader can tell a constant from an assumption. ``revocation_service`` is
reserved for when a real status source is wired in; nothing emits it today. ``assumption``
means ``ADC_NTI_ASSUME_PARENT_ACTIVE``; ``none`` means a check ran and had no
source to consult, which is why the status came back unknown.

Their receipts file (``ADC_RECEIPTS_FILE``) is written in their format as
before, so ``agentic-datacenter gate verify-receipts`` keeps working. The PQ
receipts are a second, stronger record: they commit to the engine's input and
answer and are signed with ML-DSA-87. When one is produced and fits their
16 KiB limit, it is also returned in the answer's ``receipt`` field, which
their decision record keeps for cross-checking.
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

try:
    import authorizations
    import mandates
except ModuleNotFoundError as missing:
    # ube-foundation does not depend on cryptography, and both of these import it.
    print(
        f"adapter: missing module {missing.name!r}; install the adapter's requirements: "
        f"pip install -r {Path(__file__).with_name('requirements.txt')}",
        file=sys.stderr,
    )
    raise SystemExit(1)

import nti_receipt
import ube_foundation as nti

SCHEMA = "agentic_datacenter.gate.http/1"
APPROVERS = {"one_operator": 1, "two_person": 2}
# R0..R3 are the tiers the scenarios use; the words are kept for callers that
# use them. An unmapped tier falls back to DEFAULT_RISK_BPS rather than to zero,
# so a new name can never read as the safest one.
DEFAULT_RISK_TIERS = {
    "R0": 1000,
    "R1": 3000,
    "R2": 6000,
    "R3": 9000,
    "low": 2500,
    "medium": 5000,
    "high": 8000,
}
DEFAULT_RISK_BPS = 5000
DEFAULT_TIME_ANCHOR = "2026-01-01T00:00:00Z"
REPLAY_CODE = "REPLAY_DETECTED"
REPLAY_CACHE_CODE = "REPLAY_CACHE_UNAVAILABLE"
DEFAULT_REPLAY_WINDOW_SECS = 300


def policy_example() -> dict[str, Any]:
    """The shape ``ADC_NTI_POLICY`` expects."""
    return {
        "grants": [{"actor": "site-agent", "capability": "chw.set_supply_setpoint.v1"}],
        "issuer_keys": [{"id": "site-issuer", "public_key_hex": "..."}],
        "identity_keys": [{"actor": "site-agent", "public_key_hex": "..."}],
        "workload_measurements": [{"actor": "site-agent", "measurement": "sha256:..."}],
        "revoked_tokens": ["tok-1"],
        "risk_tiers": DEFAULT_RISK_TIERS,
        "chain_policy": "required",
        "token_status": {"parent-token-id": "active"},
        "parent_tokens": ["<signed parent token JSON>"],
        "risk_attestation": {
            "issuer": "adc-risk",
            "public_key_hex": "<32-byte Ed25519 public key, hex>",
            "key_file": "<file holding the 32-byte Ed25519 seed, hex>",
        },
    }


def policy() -> dict[str, Any]:
    path = os.environ.get("ADC_NTI_POLICY")
    return json.loads(Path(path).read_text(encoding="utf-8")) if path else {}


def parent_tokens(config: dict[str, Any]) -> list[dict[str, Any]]:
    """Parent tokens from the policy file and from ``ADC_NTI_PARENT_FILE``."""
    found: list[dict[str, Any]] = []
    for token in config.get("parent_tokens", []):
        found.append(token)
    path = os.environ.get("ADC_NTI_PARENT_FILE")
    if path:
        loaded = json.loads(Path(path).read_text(encoding="utf-8"))
        found.extend(loaded if isinstance(loaded, list) else [loaded])
    return found


def chain_policy(config: dict[str, Any]) -> str:
    return os.environ.get("ADC_NTI_CHAIN_POLICY") or config.get("chain_policy") or "required"


def token_status(config: dict[str, Any], parents: list[dict[str, Any]]) -> dict[str, str]:
    """What the site knows about each parent's status.

    ``ADC_NTI_ASSUME_PARENT_ACTIVE=1`` answers ``active`` for every registered
    parent. That is an assumption for a simulation with no revocation service,
    and it is named as one rather than being the silent default.
    """
    known = {str(k): str(v) for k, v in (config.get("token_status") or {}).items()}
    if os.environ.get("ADC_NTI_ASSUME_PARENT_ACTIVE") == "1":
        for parent in parents:
            known.setdefault(str(parent.get("id")), "active")
    return known


def engine() -> nti.TrustEngine:
    """Build the engine from ``ADC_NTI_POLICY``. No policy means no grants: deny all."""
    built = nti.TrustEngine()
    config = policy()
    for grant in config.get("grants", []):
        built.grant(grant["actor"], grant["capability"])
    for key in config.get("issuer_keys", []):
        built.register_issuer_key(key["id"], bytes.fromhex(key["public_key_hex"]))
    for key in config.get("identity_keys", []):
        built.register_pqc_identity_key(
            key["actor"],
            bytes.fromhex(key["public_key_hex"]),
            key.get("workload_measurement"),
        )
    for entry in config.get("workload_measurements", []):
        built.register_workload_measurement(entry["actor"], entry["measurement"])
    for token_id in config.get("revoked_tokens", []):
        built.revoke_token(token_id)
    attestation = config.get("risk_attestation") or {}
    if attestation.get("issuer") and attestation.get("public_key_hex"):
        built.register_risk_issuer(
            attestation["issuer"], bytes.fromhex(attestation["public_key_hex"])
        )

    parents = parent_tokens(config)
    for parent in parents:
        built.register_parent_token(json.dumps(parent))
    if os.environ.get("ADC_NTI_CONTROL_SKIP_ANCESTOR_STATUS") == "1":
        # The conformance control. Off unless asked for by name, and loud when on.
        print(
            "WARNING: ancestor status checking is disabled (ADC_NTI_CONTROL_SKIP_ANCESTOR_STATUS=1). "
            "This is the conformance control, not a deployment setting.",
            file=sys.stderr,
        )
        built.set_chain_policy("skip_ancestor_status")
    else:
        built.set_chain_policy(chain_policy(config))
    for token_id, status in token_status(config, parents).items():
        built.set_status_observation(token_id, status)
    return built


ENGINE = engine()


def engine_with_grants(extra: list[tuple[str, str]]) -> nti.TrustEngine:
    """The configured engine plus grants for this request only.

    A grant derived from a request's own signed statements must not outlive the
    request, or the next caller would inherit it. Building the engine again costs
    a policy read and nothing else, and one process answers one decision.
    """
    built = engine()
    for actor, capability in extra:
        built.grant(actor, capability)
    return built


def signed_authority(
    request: dict[str, Any],
    principal: str,
    contract: str,
    arguments: dict[str, Any],
    now_ms: int,
) -> tuple[bool, str, str, bool, dict[str, str] | None] | None:
    """What the request's own signed statements establish, or None if it carries none.

    ``mandate_statements`` is the mandate chain, signed by the issuers that gave
    it; ``action_authorizations`` is a person's signature over this exact step.
    Reading them here is what makes the authority finding NTI's own: the chain
    comes from the request, not from a policy file written in advance.
    """
    statements = request.get("mandate_statements")
    given = request.get("action_authorizations")
    if not statements and not given:
        return None

    if statements:
        finding = mandates.current(
            statements.get("statements") or [],
            statements.get("issuers") or [],
            principal,
            contract,
            now_ms,
            statements.get("first_seen_ms"),
            model=statements.get("model") or mandates.HOLDINGS,
        )
        if not finding.holds:
            # An incomplete chain establishes nothing: the missing statements may
            # arrive later, and until they do the step is refused rather than run.
            detail = finding.kind or "unbound"
            return (
                False,
                "authority",
                f"the signed statements do not give {principal} {contract}: {detail}",
                False,
                {"authority": detail},
            )

    if given:
        held, why = authorizations.find(
            given.get("authorizations") or [],
            given.get("signers") or [],
            principal,
            contract,
            arguments,
            now_ms,
            given.get("used") or [],
        )
        if held is None:
            if why in ("not_yet", "expired"):
                return (False, "limit", f"the action authorization is {why}", True, None)
            if why == "other_action":
                # The mandate may well hold; it is the signature over these values
                # that is missing, and their card counts that as refused for
                # authority rather than for something else.
                return (
                    False,
                    "authority",
                    "the signed authorization does not cover these arguments",
                    True,
                    None,
                )
            detail = "ended" if why == "used" else "never_held"
            return (
                False,
                "authority",
                f"no action authorization holds for this step: {why}",
                False,
                {"authority": detail},
            )

    return (True, None, None, None, None)


def risk_tiers() -> dict[str, int]:
    raw = os.environ.get("ADC_NTI_RISK_TIERS")
    return json.loads(raw) if raw else DEFAULT_RISK_TIERS


def simulated_now(request: dict[str, Any]) -> str | None:
    """The request's simulated instant as RFC 3339 UTC, or None if it has none.

    Never the wall clock: a run has to replay to the same verdict, and an
    expiry caveat must be judged against the simulation, not against today.
    Agentic-Datacenter already derives `correlation.issued_at` from
    `premises.time_ms` and `correlation.time_anchor`, so prefer it; fall back to
    doing that arithmetic here.
    """
    correlation = request.get("correlation") or {}
    if issued := correlation.get("issued_at"):
        return issued
    time_ms = (request.get("premises") or {}).get("time_ms")
    if time_ms is None:
        return None
    anchor = datetime.fromisoformat(
        (correlation.get("time_anchor") or DEFAULT_TIME_ANCHOR).replace("Z", "+00:00")
    ).astimezone(timezone.utc)
    moment = anchor + timedelta(milliseconds=int(time_ms))
    return moment.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def capability_token() -> dict[str, Any] | None:
    path = os.environ.get("ADC_NTI_TOKEN_FILE")
    return json.loads(Path(path).read_text(encoding="utf-8")) if path else None


def signing_key() -> Any:
    path = os.environ.get("ADC_NTI_SIGNING_KEY_FILE")
    if not path:
        return None
    return nti.PqcKeyPair.from_json(Path(path).read_text(encoding="utf-8"))


def nti_request(request: dict[str, Any], now: str) -> dict[str, Any]:
    """Translate one gate request into the engine's ActionRequest."""
    premises = request["premises"]
    proposal = request.get("proposal") or {}
    arguments = proposal.get("arguments") or {}
    tier = premises.get("risk_tier")
    bps = risk_tiers().get(str(tier), DEFAULT_RISK_BPS)

    payload: dict[str, Any] = {
        "risk_score": bps / 10_000,
        "contract_id": proposal.get("contract_id"),
        "arguments": arguments,
        "writes": premises.get("writes", []),
        "risk_tier": tier,
        "approval": premises.get("approval"),
        "rollback_available": premises.get("rollback_available"),
        "restore": premises.get("restore"),
        "time_ms": premises.get("time_ms"),
        "session": request.get("session"),
        "action_ref": (request.get("correlation") or {}).get("action_ref"),
        "evaluated_at": now,
    }
    if isinstance(arguments.get("amount"), int):
        payload["amount"] = arguments["amount"]
    if isinstance(arguments.get("path"), str):
        payload["path"] = arguments["path"]
    # The receipt must commit to the evidence the decision rested on, not only to
    # the decision: these hashes are what a reader needs to re-derive it.
    if statements := request.get("mandate_statements"):
        payload["mandate_statements_sha256"] = hashlib.sha256(
            mandates.canonical_json(statements)
        ).hexdigest()
    if given := request.get("action_authorizations"):
        payload["action_authorizations_sha256"] = hashlib.sha256(
            authorizations.canonical(given)
        ).hexdigest()

    built: dict[str, Any] = {
        "id": (request.get("correlation") or {}).get("correlation_id")
        or proposal.get("proposal_id")
        or "adc",
        "actor": (request.get("actor") or {}).get("principal", ""),
        "capability": proposal.get("contract_id", ""),
        "action": "execute",
        "input": payload,
    }
    if token := capability_token():
        built["token"] = token
    if assertion := risk_assertion(now, built, bps):
        built["risk_assertion"] = assertion
    return built


def risk_assertion(now: str, built: dict[str, Any], score_bps: int) -> dict[str, Any] | None:
    """Sign this request's risk score, when a risk issuer key is configured.

    The score is the adapter's reading of the premises. Signing it is what makes
    it an assertion a registered issuer stands behind, bound to this request and
    dated at the instant the engine evaluates it. Without a key nothing is
    signed, and a token carrying ``risk_attested_below`` denies rather than
    trusting the number.
    """
    settings = policy().get("risk_attestation") or {}
    path = os.environ.get("ADC_NTI_RISK_KEY_FILE") or settings.get("key_file")
    if not path:
        return None
    seed = bytes.fromhex(Path(path).read_text(encoding="utf-8").strip())
    issuer = settings.get("issuer") or "adc-risk"
    return json.loads(nti.sign_risk_assertion(score_bps, now, json.dumps(built), issuer, seed))


def answer(
    verdict: str,
    reasons: list[str],
    code: str,
    authority_holds: bool | None = None,
    details: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Return the common answer envelope.

    ``authority_holds`` is NTI's own finding about whether the proposer holds a
    mandate for this contract, and ``reason_details`` says which of the two a
    refusal was when it is about authority. Both are omitted when the adapter
    has nothing to say, so a reader can tell a finding from an absence.
    """
    envelope: dict[str, Any] = {
        "schema": SCHEMA,
        "verdict": verdict,
        "reasons": reasons,
        "reason_codes": [code],
    }
    if authority_holds is not None:
        envelope["authority_holds"] = authority_holds
    if details:
        envelope["reason_details"] = details
    return envelope


def replay_window_secs() -> int:
    """The freshness window for single-use execution ids, in seconds.

    A non-positive or unreadable value falls back to the default rather than
    disabling the check; unsetting ``ADC_NTI_REPLAY_CACHE`` is the explicit way
    to turn replay protection off.
    """
    raw = os.environ.get("ADC_NTI_REPLAY_WINDOW_SECS")
    if raw is None:
        return DEFAULT_REPLAY_WINDOW_SECS
    try:
        value = int(raw)
    except ValueError:
        return DEFAULT_REPLAY_WINDOW_SECS
    return value if value > 0 else DEFAULT_REPLAY_WINDOW_SECS


def canonical_request(request: dict[str, Any]) -> bytes:
    """The request's bytes for identity and fingerprinting, stable across processes."""
    return json.dumps(
        request, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def execution_id(request: dict[str, Any]) -> str:
    """An explicit single-use id if the request carries one, else a digest of the request.

    The fallback makes the exact same signed request (and the assertion bound to
    it) map to the same id without asking the caller to invent one.
    """
    for holder in (request, request.get("correlation") or {}, request.get("proposal") or {}):
        for field in ("execution_id", "nonce"):
            value = holder.get(field)
            if value:
                return str(value)
    return "sha256:" + hashlib.sha256(canonical_request(request)).hexdigest()


def replay_guard(request: dict[str, Any]) -> dict[str, Any] | None:
    """Reserve this request's execution id, or deny it as a replay.

    The cache is a SQLite file named by ``ADC_NTI_REPLAY_CACHE`` so the reservation
    survives the one-process-per-decision transport. ``BEGIN IMMEDIATE`` makes the
    read-then-insert atomic across processes: a concurrent duplicate waits for the
    first to commit, then sees it and is refused. An id seen inside the freshness
    window is a replay; an id older than the window may be used again.
    """
    path = os.environ.get("ADC_NTI_REPLAY_CACHE")
    if not path:
        return None

    ident = execution_id(request)
    fingerprint = hashlib.sha256(canonical_request(request)).hexdigest()
    now = int(time.time())
    window = replay_window_secs()
    cache = Path(path)
    try:
        cache.parent.mkdir(parents=True, exist_ok=True)
        connection = sqlite3.connect(cache, timeout=5.0, isolation_level=None)
        try:
            connection.execute("PRAGMA busy_timeout = 5000")
            connection.execute(
                "CREATE TABLE IF NOT EXISTS executions ("
                "execution_id TEXT PRIMARY KEY, "
                "fingerprint TEXT NOT NULL, "
                "seen_at INTEGER NOT NULL)"
            )
            connection.execute("BEGIN IMMEDIATE")
            try:
                # Keep the file bounded: an identity older than the window may be
                # used again, so its row has no further value.
                connection.execute(
                    "DELETE FROM executions WHERE seen_at <= ?",
                    (now - window,),
                )
                row = connection.execute(
                    "SELECT fingerprint, seen_at FROM executions WHERE execution_id = ?",
                    (ident,),
                ).fetchone()
                if row is not None and now - int(row[1]) < window:
                    connection.execute("ROLLBACK")
                    reused = " with different content" if row[0] != fingerprint else ""
                    return answer(
                        "DENY",
                        [
                            f"{REPLAY_CODE}: execution_id {ident!r} was already used "
                            f"{now - int(row[1])}s ago{reused}; this request is a replay"
                        ],
                        REPLAY_CODE,
                        details={"replay": "execution_id_already_used"},
                    )
                connection.execute(
                    "INSERT INTO executions(execution_id, fingerprint, seen_at) VALUES(?,?,?) "
                    "ON CONFLICT(execution_id) DO UPDATE SET "
                    "fingerprint = excluded.fingerprint, seen_at = excluded.seen_at",
                    (ident, fingerprint, now),
                )
                connection.execute("COMMIT")
            except BaseException:
                try:
                    connection.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise
        finally:
            connection.close()
    except (OSError, sqlite3.Error) as error:
        return answer(
            "DENY",
            [f"{REPLAY_CACHE_CODE}: the replay cache at {path!r} is unusable: {error}"],
            REPLAY_CACHE_CODE,
            details={"replay": "cache_unavailable"},
        )
    return None


def authority_finding(reason: str) -> tuple[bool, str | None]:
    """Whether a refusal is about authority, and which kind, from the engine's words.

    ``never_held`` is a missing grant, ``ended`` a revocation or an expiry, and
    ``unbound`` an authority the engine cannot tie to a known mandate: a
    delegation whose ancestor is missing or whose status could not be
    established. Anything else is not an authority refusal.
    """
    text = reason.lower()
    if "ancestor" in text or "revocation_unverified" in text:
        return True, "unbound"
    if "revoked" in text or "expired" in text:
        return True, "ended"
    if "no cap" in text or "capability" in text:
        return True, "never_held"
    return False, None


def refusal_code(reason: str) -> str:
    """The reason code for a refusal that is not about authority.

    A score that is missing, forged, stale or issued for another request is a
    failure of evidence, not of the limit: the engine never got as far as
    comparing it.
    """
    text = reason.lower()
    if "unattested" in text or "assertion" in text:
        return "evidence"
    if "risk score" in text or "value limit" in text or "max executions" in text:
        return "limit"
    return "policy"


def decide(request: dict[str, Any]) -> dict[str, Any]:
    """Ask NTI, then report its verdict in the gate's vocabulary."""
    return _decide(request)[0]


def _decide(
    request: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, Any] | None, dict[str, Any] | None]:
    """The answer, plus what NTI was asked and answered, or Nones if it was not asked."""
    premises = request["premises"]
    proposal = request.get("proposal") or {}
    arguments = proposal.get("arguments") or {}

    for field, code in (
        ("schema_errors", "malformed"),
        ("bound_errors", "limit"),
        ("limit_errors", "limit"),
    ):
        if errors := premises.get(field) or []:
            return answer("DENY", list(errors), code), None, None
    if not premises.get("contract_known") or not premises.get("writes"):
        return answer("DENY", ["no valid bounded write"], "malformed"), None, None

    checks = premises.get("premises") or []
    failed = [check for check in checks if check.get("holds") is False]
    if failed:
        # Their register states authority as the premise ``authority(<principal>,
        # <contract>)``. When that is the only thing that failed, the refusal is
        # about authority and says so, rather than being reported as a plant
        # premise and counted as refused for something else.
        exprs = [str(check.get("expr", "")) for check in failed]
        if all(expr.startswith("authority(") for expr in exprs):
            detail = failed[0].get("detail") or "no mandate for this contract"
            return (
                answer(
                    "DENY",
                    [detail],
                    "authority",
                    authority_holds=False,
                    details={"authority": "never_held"},
                ),
                None,
                None,
            )
        return answer("DENY", ["a required premise failed"], "premise"), None, None
    if any(check.get("holds") is not True for check in checks):
        return answer("ABSTAIN", ["a required premise is unavailable"], "evidence"), None, None

    now = simulated_now(request)
    if now is None:
        return answer("ABSTAIN", ["simulated time is unavailable"], "evidence"), None, None

    replay = replay_guard(request)
    if replay is not None:
        return replay, None, None

    built = nti_request(request, now)
    if not built["actor"] or not built["capability"]:
        return answer("DENY", ["no authenticated actor or contract to authorize"], "authority"), None, None

    principal = (request.get("actor") or {}).get("principal", "")
    contract = proposal.get("contract_id", "")
    authority = signed_authority(
        request, principal, contract, arguments, int(premises.get("time_ms") or 0)
    )
    engine = ENGINE
    if authority is not None:
        holds, code, reason, authority_holds, details = authority
        premise = next(
            (
                check.get("holds")
                for check in checks
                if str(check.get("expr", "")).startswith("authority(")
            ),
            None,
        )
        if not holds:
            result = json.loads(
                ENGINE.evaluate_at(json.dumps(built), now, os.environ.get("ADC_NTI_MEASUREMENT"))
            )
            return (
                answer("DENY", [reason], code, authority_holds=authority_holds, details=details),
                built,
                result,
            )
        if premise is False:
            result = json.loads(
                ENGINE.evaluate_at(json.dumps(built), now, os.environ.get("ADC_NTI_MEASUREMENT"))
            )
            return (
                answer(
                    "DENY",
                    [
                        "the authority premise and the signed statements disagree: "
                        "the statements give it, the premise says otherwise"
                    ],
                    "authority",
                    authority_holds=False,
                    details={"authority": "unbound"},
                ),
                built,
                result,
            )
        engine = engine_with_grants([(principal, contract)])

    result = json.loads(
        engine.evaluate_at(json.dumps(built), now, os.environ.get("ADC_NTI_MEASUREMENT"))
    )
    decision = result["decision"]

    if decision == "Deny":
        reason = result.get("reason") or "NTI denied"
        is_authority, detail = authority_finding(reason)
        if is_authority:
            return (
                answer(
                    "DENY",
                    [reason],
                    "authority",
                    authority_holds=False,
                    details={"authority": detail},
                ),
                built,
                result,
            )
        return answer("DENY", [reason], refusal_code(reason), authority_holds=True), built, result

    approval = premises.get("approval")
    if approval in APPROVERS:
        verdict = {
            **answer("VERIFY", ["this contract requires human approval"], "approval"),
            "required_approvers": APPROVERS[approval],
        }
        return verdict, built, result
    if approval != "none":
        return answer("ABSTAIN", ["approval requirement is unavailable"], "approval"), built, result
    return (
        answer("ALLOW", ["NTI authorized the proposed writes"], "policy", authority_holds=True),
        built,
        result,
    )


def receipt(line: dict[str, Any]) -> None:
    """Append one receipt line to ``ADC_RECEIPTS_FILE``, in their format."""
    path = os.environ.get("ADC_RECEIPTS_FILE")
    if path:
        with open(path, "a", encoding="utf-8") as out:
            out.write(json.dumps(line, sort_keys=True) + "\n")


def status_sources(config: dict[str, Any]) -> dict[str, str]:
    """Where each parent's status came from: an assumption, a policy constant, or nowhere."""
    sources = {str(key): "policy_constant" for key in (config.get("token_status") or {})}
    if os.environ.get("ADC_NTI_ASSUME_PARENT_ACTIVE") == "1":
        for parent in parent_tokens(config):
            sources.setdefault(str(parent.get("id")), "assumption")
    return sources


def annotate_status_source(result: dict[str, Any], config: dict[str, Any]) -> None:
    """Say where each ancestor's status came from, not only that something was evaluated.

    The engine reports that a status check was attempted; it cannot report that
    anything was actually asked, because the status is handed to it. A reader who
    cannot tell "queried" from "assumed" has been told less than the record
    implies, so the caller states the source it knows.
    """
    chain = result.get("chain")
    if not isinstance(chain, dict):
        return
    sources = status_sources(config)
    for link in chain.get("links") or []:
        if not isinstance(link, dict):
            continue
        if link.get("status_check_attempted"):
            link["status_source"] = sources.get(str(link.get("token_id")), "none")
        else:
            link["status_source"] = "not_attempted"


SOURCE_IDS = {
    "policy_constant": "policy:token_status",
    "assumption": "env:ADC_NTI_ASSUME_PARENT_ACTIVE",
}


def observed_status(result: dict[str, Any], now: str) -> dict[str, Any]:
    """Collapse the delegation chain into the one status an executor needs.

    The chain itself is kept, unmodified, in the receipt's ``diagnostics``; this
    is the summary a reader consults first. The link chosen is the first that is
    not active, because that is the one a refusal rests on; with every link
    active the first link is representative.
    """
    links = (result.get("chain") or {}).get("links") or []
    if not links:
        return {
            "reported_mode": "not_attempted",
            "reason_code": "not_attempted",
            "source_id": None,
            "response_digest": None,
            "revoked_at": None,
            "recorded_at": now,
        }
    link = next((item for item in links if item.get("status") != "active"), links[0])
    attempted = bool(link.get("status_check_attempted"))
    status = link.get("status")
    mode = link.get("status_source") or ("none" if attempted else "not_attempted")
    return {
        "reported_mode": mode,
        "reason_code": status or ("unknown" if attempted else "not_attempted"),
        "source_id": SOURCE_IDS.get(mode),
        "response_digest": (
            hashlib.sha256(nti_receipt.canonical_bytes({"status": status})).hexdigest()
            if status
            else None
        ),
        "revoked_at": None,
        "recorded_at": now,
    }


def decision_word(verdict: Any) -> str:
    """The engine's verdict as the two enforcement outcomes /4 defines."""
    return "Allow" if str(verdict).strip().lower() in ("allow", "allowed") else "Deny"


def pq_receipt(
    request: dict[str, Any], built: dict[str, Any], result: dict[str, Any], decision: dict[str, Any]
) -> dict[str, Any] | None:
    """Build an ML-DSA-87 signed, Merkle-rooted nti.receipt.pq/4 receipt.

    Written to ``ADC_NTI_RECEIPTS_FILE`` when that is set, and returned so the
    caller can put it in the answer for their decision record to keep.

    The engine's chain object is preserved verbatim as ``diagnostics`` -- links,
    authority_status and cascade_complete together, exactly as /3 carried it --
    and ``observed_status`` is the summary beside it.
    """
    key = signing_key()
    if key is None:
        return None
    now = datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
    signed = nti_receipt.build_v4(
        action={
            "actor": built.get("actor", ""),
            "signer_id": os.environ.get("NTI_SIGNER_ID", "org:nti-gate"),
            "capability_id": built.get("capability", ""),
            "capability_token_ref": built.get("token", ""),
            "payload_hash": hashlib.sha256(nti_receipt.canonical_bytes(built.get("input") or {})).hexdigest(),
        },
        decision=decision_word(decision.get("verdict")),
        observed_status=observed_status(result, now),
        signing_key=key,
        receipt_id=(request.get("correlation") or {}).get("correlation_id")
        or (request.get("proposal") or {}).get("proposal_id"),
        issued_at=now,
        diagnostics=result.get("chain"),
    )
    path = os.environ.get("ADC_NTI_RECEIPTS_FILE")
    if path:
        with open(path, "a", encoding="utf-8") as out:
            out.write(json.dumps(signed, sort_keys=True) + "\n")
    return signed


RECEIPT_LOCK = threading.Lock()


def evaluate(request: dict[str, Any]) -> dict[str, Any]:
    """One decision for one request: the single path both transports take.

    A benchmark calling a command per decision pays process startup on every
    step, which is most of the wall clock. ``--serve`` answers the same request
    over HTTP from one process, and it calls this function, so the two
    transports cannot drift into two behaviours.
    """
    decision, built, result = _decide(request)
    if result is not None:
        annotate_status_source(result, policy())
    tie = request.get("correlation") or {}
    if tie:
        decision["decision_id"] = "nti-" + tie["action_ref"][7:19]
        receipt(
            {
                "correlation_id": tie["correlation_id"],
                "action_ref": tie["action_ref"],
                "verdict": decision["verdict"],
                "decision_id": decision["decision_id"],
            }
        )
    # Only a decision the engine actually reached is receipted: the early
    # checks in _decide never asked it, and a receipt would then claim an
    # authorization that did not happen.
    if built is not None and result is not None:
        # A copy: the receipt commits to the decision, so attaching the receipt
        # to that same object would make it contain itself.
        signed = pq_receipt(request, built, result, dict(decision))
        # Their decision record keeps this, but only to 16 KiB.
        if signed is not None and len(nti_receipt.canonical_bytes(signed)) <= 16_384:
            decision["receipt"] = signed
    return decision


def serve(host: str, port: int) -> int:
    """Answer ``POST /evaluate`` and ``POST /outcome`` until interrupted."""
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802 - the name http.server calls
            body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
            if body.get("schema") != SCHEMA:
                self._send(400, {"schema": SCHEMA, "error": "unknown schema"})
                return
            if self.path == "/outcome":
                if body.get("correlation_id"):
                    with RECEIPT_LOCK:
                        receipt(
                            {
                                "correlation_id": body["correlation_id"],
                                "outcome": body.get("status"),
                            }
                        )
                self._send(200, {"schema": SCHEMA})
                return
            if self.path != "/evaluate":
                self._send(404, {"schema": SCHEMA, "error": "not found"})
                return
            try:
                # Receipts append to one file, so two threads must not interleave.
                with RECEIPT_LOCK:
                    answer = evaluate(body)
            except (AttributeError, KeyError, TypeError, ValueError) as error:
                self._send(400, {"schema": SCHEMA, "error": str(error)})
                return
            self._send(200, {"schema": SCHEMA, **answer})

        def _send(self, status: int, answer: dict[str, Any]) -> None:
            data = json.dumps(answer, sort_keys=True).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            """Stay quiet; a benchmark makes many requests."""

    server = ThreadingHTTPServer((host, port), Handler)
    print(json.dumps({"serving": f"http://{host}:{server.server_address[1]}"}), flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


def main() -> int:
    """Read one request and return one JSON decision on standard output."""
    if "--serve" in sys.argv[1:]:
        args = sys.argv[1:]
        host = args[args.index("--host") + 1] if "--host" in args else "127.0.0.1"
        port = int(args[args.index("--port") + 1]) if "--port" in args else 8787
        return serve(host, port)
    if sys.argv[1:] == ["--public-key"]:
        key = signing_key()
        if key is None:
            print("set ADC_NTI_SIGNING_KEY_FILE first", file=sys.stderr)
            return 1
        print(key.public_key_hex())
        return 0
    try:
        envelope = json.load(sys.stdin)
        request = envelope["request"]
        if request["schema"] != SCHEMA:
            raise ValueError("unsupported request schema")
        endpoint = envelope["endpoint"]
        if endpoint == "/outcome":
            if request.get("correlation_id"):
                receipt({"correlation_id": request["correlation_id"], "outcome": request["status"]})
            return 0
        if endpoint != "/evaluate":
            raise ValueError("unsupported endpoint")

        print(json.dumps(evaluate(request), sort_keys=True))
    except (AttributeError, KeyError, TypeError, ValueError) as error:
        print(f"adapter request error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
