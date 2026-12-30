"""The rule set a `nti.receipt.pq/7` receipt asks.

`/5` binds an authority object and asks eight questions about it. `/7` binds the
same object in a richer form -- who received the grant, which rule was applied,
which signed statement was read about revocation, what parameters the action
carried -- and asks five more. Those five cannot be answered from `/5` evidence
at all, so they are a new revision rather than a stricter reading of an old one.

The division of labour inside the thirteen dimensions:

* `receipt_integrity`, `signature_validity` and `signer_identity` are filled in
  by `authorization.evaluate` before dispatch, because they are the same
  questions in every rule set.
* `authority_validity` asks whether the grant verifies under a key the receiver
  configured and whether its window contains the instant.
* `capability_validity` asks whether the grant's scope covers the capability and
  parameters the action reports, and whether the action's parameters are the
  ones the receipt binds.
* `delegation_validity` asks whether every link verifies, narrows, stays inside
  its parent's lifetime, and ends at the principal that acted.
* `revocation_status` asks whether a statement signed by the authority -- not by
  the issuer under examination -- says the grant was live.
* `policy_compliance` asks which rule governs, who chose it, and whether the
  evidence satisfies it.
* `authorization_decision`, `expected_effect_match`, `observed_execution_effect`
  are the same questions `/5` asks, answered by the same code.
* `evaluation_time_validity` asks whether the grant was live at a named instant,
  answered only from the bound signed statement.
* `receiver_admission` asks whether this receiver's own admission policy is
  satisfied, and is `not_established` when the receiver configured none.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from . import grants, revocation_applied
from .authority_publication import PublicationEvidence, verify_publication
from .authorization import (
    ADMISSION_SCHEMA,
    CONTRADICTED,
    DIMENSIONS_V7,
    ESTABLISHED,
    INSTANT_SOURCES,
    KEYRING_SCHEMA,
    NOT_ESTABLISHED,
    POLICY_ACCEPTANCE,
    POLICY_EXECUTION,
    POLICY_INSTANT,
    POLICY_SCHEMA,
    POLICY_SIGNING,
    POLICIES,
    V7_SCHEMAS,
    Report,
    _expected_effect,
    _fmt,
    _observed_effect,
    _status_consistency,
    note_application,
    canonical_bytes,
    parse_instant,
    sha256_hex,
)


def _as_states(supplied) -> list:
    """The statements a caller supplied, as a list. One statement is a list of one."""
    if supplied is None:
        return []
    if isinstance(supplied, (list, tuple)):
        return list(supplied)
    return [supplied]


def load_keyring(path) -> tuple[dict[str, bytes], dict[str, str], list[str]]:
    """A receiver's configured signers, and the principals they belong to.

    A key id is a commitment, not a label. A keyring entry whose id is not the
    digest of the key it carries would let a receiver accept a signature under
    one key while reporting another, so the entry is refused rather than used.

    An entry MAY carry `identity`: the principal that key speaks for. When it
    does, a delegation link signed under that key must name that principal, and
    the receiver can then check the name a link asserts instead of taking it.
    Without it a signature still verifies; what it does not do is say whose.
    """
    import json
    from pathlib import Path

    problems: list[str] = []
    try:
        document = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return {}, {}, [f"keyring could not be read: {exc}"]
    if not isinstance(document, dict) or document.get("schema") != KEYRING_SCHEMA:
        return {}, {}, [f"keyring does not declare schema {KEYRING_SCHEMA}"]
    keys: dict[str, bytes] = {}
    identities: dict[str, str] = {}
    for index, entry in enumerate(document.get("keys") or []):
        if not isinstance(entry, dict):
            problems.append(f"keyring entry {index} is not an object")
            continue
        key_id = entry.get("key_id")
        hexed = entry.get("public_key")
        if not isinstance(key_id, str) or not isinstance(hexed, str):
            problems.append(f"keyring entry {index} has no key_id or public_key")
            continue
        try:
            material = bytes.fromhex(hexed)
        except ValueError:
            problems.append(f"keyring entry {index} public_key is not hex")
            continue
        computed = "sha256:" + sha256_hex(material)
        if computed != key_id:
            problems.append(
                f"keyring entry {index} is labelled {key_id} and its key hashes to {computed}"
            )
            continue
        keys[key_id] = material
        identity = entry.get("identity")
        if isinstance(identity, str) and identity:
            identities[key_id] = identity
        elif identity is not None:
            problems.append(f"keyring entry {index} identity is not a non-empty string")
    return keys, identities, problems


def policy_digest(document: dict) -> str:
    """The content address of a policy document. The document carries no digest."""
    return "sha256:" + sha256_hex(canonical_bytes(document))


def _load_document(path, schema: str, what: str) -> tuple[dict | None, list[str]]:
    import json
    from pathlib import Path

    try:
        document = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return None, [f"{what} could not be read: {exc}"]
    if not isinstance(document, dict):
        return None, [f"{what} is not an object"]
    if document.get("schema") != schema:
        return None, [f"{what} declares schema {document.get('schema')!r}, not {schema}"]
    return document, []


def load_policy(path) -> tuple[dict | None, list[str]]:
    return _load_document(path, POLICY_SCHEMA, "policy")


def load_admission(path) -> tuple[dict | None, list[str]]:
    return _load_document(path, ADMISSION_SCHEMA, "admission policy")


def resolve_instant_v7(receipt: dict, policy_name: str | None, explicit: str | None) -> tuple:
    """The instant, the reason there is none, and the member it came from."""
    if explicit is not None:
        parsed = parse_instant(explicit)
        if parsed is None:
            return None, f"--evaluate-at {explicit!r} is not an RFC 3339 instant with an offset", "--evaluate-at"
        return parsed, None, "--evaluate-at"
    name = policy_name or POLICY_SIGNING
    if name == POLICY_INSTANT:
        return None, "authority-at-instant needs an explicit instant: pass --evaluate-at", "none"
    source = INSTANT_SOURCES.get(name)
    if source is None:
        return None, f"policy {name!r} is not one this verifier implements", "none"
    node = receipt
    for part in source.split("."):
        node = node.get(part) if isinstance(node, dict) else None
    parsed = parse_instant(node)
    if parsed is None:
        return None, (
            f"the policy evaluates authority at {name} ({source}), and the receipt carries no "
            "readable instant there: the instant is missing, not now and not the issuance time"
        ), source
    return parsed, None, source


def time_model(receipt: dict, state, instant, source, policy_name, policy_source) -> dict:
    """Every instant the evidence carries, which one was used, and which are absent."""
    acceptance = receipt.get("acceptance") if isinstance(receipt.get("acceptance"), dict) else {}
    status = receipt.get("observed_status") if isinstance(receipt.get("observed_status"), dict) else {}
    authority = receipt.get("authority") if isinstance(receipt.get("authority"), dict) else {}
    present = {
        "receipt.issued_at": receipt.get("issued_at"),
        "observed_status.recorded_at": status.get("recorded_at"),
        "acceptance.accepted_at": acceptance.get("accepted_at"),
        "authority.authorized_at": authority.get("authorized_at"),
        "authority.expires_at": authority.get("expires_at"),
        "observed_status.revoked_at": status.get("revoked_at"),
        "authority_state.issued_at": state.document.get("issued_at") if state is not None else None,
        "authority_state.revoked_at": state.document.get("revoked_at") if state is not None else None,
    }
    return {
        "policy": policy_name,
        "policy_source": policy_source,
        "instant": _fmt(instant) if instant else None,
        "instant_source": source,
        "present": present,
        "absent": [name for name, value in present.items() if value is None],
        "verification_time_used": False,
    }


def _authority_v7(report, receipt, authority, *, instant, keys, verifier) -> None:
    if not isinstance(authority, dict):
        report.set(
            "authority_validity",
            NOT_ESTABLISHED,
            "the receipt carries no authority object: nothing states who authorised the effect",
        )
        return
    if authority.get("schema") != grants.AUTHORITY_SCHEMA:
        report.set(
            "authority_validity",
            CONTRADICTED,
            f"the grant declares schema {authority.get('schema')!r}, and {V7_SCHEMAS[0]} admits "
            f"{grants.AUTHORITY_SCHEMA}: the document breaks the rule set it names",
            [f"schema={authority.get('schema')}"],
        )
        report.failures.append(
            f"authority schema is {authority.get('schema')!r}, not {grants.AUTHORITY_SCHEMA}"
        )
        return

    computed = grants.named_id(authority, "authorization_id")
    if authority.get("authorization_id") != computed:
        report.set(
            "authority_validity",
            CONTRADICTED,
            "the grant's identifier does not match its content",
            [f"authorization_id={authority.get('authorization_id')}", f"recomputed={computed}"],
        )
        report.failures.append(
            f"authority.authorization_id is {authority.get('authorization_id')}, content hashes to {computed}"
        )
        return

    key_id = authority.get("authorizer_key_id")
    key = (keys or {}).get(key_id) if isinstance(key_id, str) else None
    signature = authority.get("signature") if isinstance(authority.get("signature"), dict) else {}
    if key is None:
        report.set(
            "authority_validity",
            NOT_ESTABLISHED,
            "the receiver supplied no key under the id the grant names, so the grant's own "
            "signature was not checked",
            [f"authorizer_key_id={key_id}"],
        )
        report.undecidable.append(f"authority is signed by {key_id!r} and no key under that id was supplied")
        return
    if verifier is None:
        report.set("authority_validity", NOT_ESTABLISHED, "no signature verifier was supplied")
        return
    body = canonical_bytes({k: v for k, v in authority.items() if k != "signature"})
    if not verifier(signature.get("alg"), key, signature.get("value") or "", body):
        report.set(
            "authority_validity",
            CONTRADICTED,
            "the grant's signature does not verify under the key it names",
            [f"alg={signature.get('alg')}", f"authorizer_key_id={key_id}"],
        )
        report.failures.append(f"authority signature does not verify under {key_id}")
        return
    if not isinstance(authority.get("subject_id"), str) or not authority.get("subject_id"):
        report.set(
            "authority_validity",
            NOT_ESTABLISHED,
            "the grant names no subject_id: a receiver cannot tell who it was granted to",
            [f"authorizer_id={authority.get('authorizer_id')}"],
        )
        return
    if instant is None:
        report.set(
            "authority_validity",
            NOT_ESTABLISHED,
            "the grant's signature verifies, and its validity window cannot be read without an "
            "evaluation instant",
            [f"authorizer_key_id={key_id}"],
        )
        return

    start = parse_instant(authority.get("authorized_at"))
    expiry = parse_instant(authority.get("expires_at"))
    if start is None or expiry is None:
        report.set("authority_validity", NOT_ESTABLISHED, "the grant carries no readable validity window")
        report.undecidable.append("authority authorized_at/expires_at is not a readable RFC 3339 instant")
        return
    if instant < start:
        report.set(
            "authority_validity",
            CONTRADICTED,
            "the grant did not exist yet at the instant it is evaluated at",
            [f"authorized_at={_fmt(start)}", f"instant={_fmt(instant)}"],
        )
        report.failures.append(f"authority was granted at {_fmt(start)}, after the instant {_fmt(instant)}")
        return
    if instant > expiry:
        report.set(
            "authority_validity",
            CONTRADICTED,
            "the grant had expired before the instant it is evaluated at",
            [f"expires_at={_fmt(expiry)}", f"instant={_fmt(instant)}"],
        )
        report.failures.append(f"authority expired at {_fmt(expiry)}, before the instant {_fmt(instant)}")
        return
    report.set(
        "authority_validity",
        ESTABLISHED,
        "the grant's signature verifies under the key it names, its window contains the instant, "
        "and it names both who granted it and who received it",
        [
            f"authorizer_key_id={key_id}",
            f"authorizer_id={authority.get('authorizer_id')}",
            f"subject_id={authority.get('subject_id')}",
            f"window {_fmt(start)}..{_fmt(expiry)} contains {_fmt(instant)}",
        ],
    )


def _capability_v7(report, receipt, authority, effective_scope=None) -> grants.ScopeVerdict:
    action = receipt.get("action") if isinstance(receipt.get("action"), dict) else {}
    parameters = action.get("parameters")
    payload = action.get("payload_hash")
    if isinstance(parameters, dict):
        computed = sha256_hex(canonical_bytes(parameters))
        if payload != computed:
            report.set(
                "capability_validity",
                CONTRADICTED,
                "the action's parameters do not hash to the payload the receipt binds",
                [f"payload_hash={payload}", f"parameters hash to {computed}"],
            )
            report.failures.append(
                f"action.payload_hash is {payload} and action.parameters hash to {computed}: the "
                "receipt commits to an effect it does not carry"
            )
            return grants.ScopeVerdict(CONTRADICTED, ["parameters do not match the payload digest"])
    if not isinstance(authority, dict):
        report.set(
            "capability_validity",
            NOT_ESTABLISHED,
            "the receipt carries no authority object, so nothing bounds the capability",
        )
        return grants.ScopeVerdict(NOT_ESTABLISHED, ["no authority object"])
    scope = effective_scope if isinstance(effective_scope, dict) else authority.get("scope")
    verdict = grants.scope_admits(scope, grants.action_capability(action), parameters)
    if verdict.state == ESTABLISHED:
        basis = "the grant's scope covers the capability and every parameter the action reports"
    else:
        basis = "; ".join(verdict.reasons)
    report.set("capability_validity", verdict.state, basis, verdict.evidence)
    if verdict.state == CONTRADICTED:
        report.failures.extend(verdict.reasons)
    elif verdict.state == NOT_ESTABLISHED:
        report.undecidable.extend(verdict.reasons)
    return verdict


def _terminal_scope(receipt: dict, authority: dict) -> dict | None:
    """The narrowest scope the action must satisfy: the last link's, or the grant's."""
    delegation = receipt.get("delegation")
    if isinstance(delegation, list) and delegation:
        last = delegation[-1]
        if isinstance(last, dict) and isinstance(last.get("scope"), dict):
            return last["scope"]
    return authority.get("scope")


def _delegation_v7(
    report, receipt, authority, *, keys, verifier, instant, max_depth, identities=None, require_identities=False
) -> None:
    action = receipt.get("action") if isinstance(receipt.get("action"), dict) else {}
    depth = max_depth or grants.DEFAULT_MAX_DEPTH
    if not isinstance(authority, dict):
        report.set(
            "delegation_validity",
            NOT_ESTABLISHED,
            "the receipt carries no authority object, so a chain has nothing to be anchored to",
        )
        return
    verdict = grants.verify_chain(
        authority,
        receipt.get("delegation"),
        verifier=verifier,
        keys=keys,
        instant=instant,
        actor=action.get("actor"),
        identities=identities,
        require_identities=require_identities,
        max_depth=depth,
        fmt=_fmt,
    )
    if verdict.state == ESTABLISHED:
        report.set(
            "delegation_validity",
            ESTABLISHED,
            "every link is signed by a key the receiver configured, narrows the link above it, does "
            f"not outlive it, and the chain ends at the principal that acted ({verdict.terminal_subject})",
            verdict.evidence,
        )
        return
    report.set(
        "delegation_validity",
        verdict.state,
        "; ".join(verdict.reasons) or "the chain does not hold together",
        verdict.evidence,
    )
    if verdict.state == CONTRADICTED:
        report.failures.extend(verdict.reasons)
    else:
        report.undecidable.extend(verdict.reasons)


@dataclass
class RevocationEvidence:
    """Which received statement about the grant is the one of record, and why.

    A receiver may hold several statements signed by the authority about the
    same grant: one issued before a revocation and one after, or two that
    disagree. The rule has to be written down or two verifiers will disagree.

    The rule: a statement is evidence when it verifies, when its content hash is
    the reference the grant names, and when it was issued at or after the
    instant being judged -- a statement cannot say what was true before it
    existed. A statement that leaves the grant live at the instant is a claim
    about the present, so it must also carry a `next_update` at or after the
    instant; an absent `next_update` is not a freshness claim. A statement that
    records a revocation at or before the instant need not carry one: a
    withdrawal already observed is not made less true by age. Among the
    statements that qualify, the one with the latest `issued_at` is the
    statement of record, because it is the authority's latest word on its own
    grant and `issued_at` is inside the signature. Two statements issued at the
    same instant that disagree are not resolvable by reading, so they
    contradict.
    """

    selected: object | None = None
    considered: int = 0
    discarded: list[str] = field(default_factory=list)
    conflict: str | None = None
    selected_issued_at: str | None = None


def _binds_to_grant(state, authority: dict) -> tuple[bool, str]:
    """Whether a statement is about *this* grant, by identity rather than by hash.

    A content address binds one exact statement, which is strong and also frozen:
    a revocation published after the grant was issued cannot carry the hash the
    grant committed to. An authority therefore needs a second way for its later
    statements to be read: the statement names the grant it is about, and the
    key that signed it is the key the grant names as its own authoriser. That
    pair is a binding too, and it is the one that makes a revocation reachable.
    """
    if not isinstance(authority, dict):
        return False, "the receipt carries no grant for a statement to name"
    named = state.document.get("authorization_id")
    if not isinstance(named, str) or not named:
        return False, "it names no authorization_id"
    if named != authority.get("authorization_id"):
        return False, f"it names grant {named} and the receipt carries {authority.get('authorization_id')}"
    authorizer = authority.get("authorizer_id")
    if state.authorizer_id is not None and authorizer is not None and state.authorizer_id != authorizer:
        return False, (
            f"it is issued by {state.authorizer_id!r} and the grant was issued by {authorizer!r}"
        )
    expected_key = authority.get("authorizer_key_id")
    if not isinstance(expected_key, str) or state.signer_key_id != expected_key:
        return False, (
            f"it is signed under {state.signer_key_id!r} and the grant names "
            f"{expected_key!r} as its authoriser"
        )
    return True, ""


def select_authority_state(states, instant, reference, authority=None) -> RevocationEvidence:
    evidence = RevocationEvidence(considered=len(states))
    candidates = []
    for index, state in enumerate(states):
        label = f"statement[{index}]"
        if not state.verified:
            evidence.discarded.append(f"{label} is not verified: {state.why}")
            continue
        bound = "sha256:" + sha256_hex(
            canonical_bytes({k: v for k, v in state.document.items() if k != "signature"})
        )
        if bound != reference:
            ok, why = _binds_to_grant(state, authority) if authority is not None else (False, "")
            if not ok:
                evidence.discarded.append(
                    f"{label} hashes to {bound} and the grant names {reference}"
                    + (f", and it does not name the grant: {why}" if why else "")
                )
                continue
        raw_revoked = state.document.get("revoked_at")
        if raw_revoked is not None and state.revoked_at is None:
            evidence.discarded.append(f"{label} carries an unreadable revoked_at")
            continue
        raw_next = state.document.get("next_update")
        if raw_next is not None and state.next_update is None:
            evidence.discarded.append(f"{label} carries an unreadable next_update")
            continue
        live_at_instant = instant is not None and (
            state.revoked_at is None or state.revoked_at > instant
        )
        if live_at_instant and state.next_update is None:
            evidence.discarded.append(
                f"{label} leaves the grant live at {_fmt(instant)} and carries no next_update: "
                "without it, the statement does not claim to describe the present"
            )
            continue
        if live_at_instant and instant > state.next_update:
            evidence.discarded.append(
                f"{label} was good until {_fmt(state.next_update)} and the instant is {_fmt(instant)}: "
                "it had stopped describing the present"
            )
            continue
        issued = parse_instant(state.document.get("issued_at"))
        if issued is None:
            evidence.discarded.append(f"{label} carries no readable issued_at")
            continue
        if instant is not None and issued < instant:
            evidence.discarded.append(
                f"{label} was issued at {_fmt(issued)}, before the instant {_fmt(instant)}: it cannot "
                "say what was true at that instant"
            )
            continue
        candidates.append((issued, index, state))

    if not candidates:
        return evidence

    candidates.sort(key=lambda item: (item[0], item[1]))
    latest = candidates[-1]
    tied = [item for item in candidates if item[0] == latest[0]]
    revoked_seen = {fmt_value(item[2].revoked_at) for item in tied}
    if len(revoked_seen) > 1:
        evidence.conflict = (
            f"{len(tied)} statements signed by the authority were issued at {_fmt(latest[0])} and "
            "disagree about whether the grant was revoked: " + ", ".join(sorted(revoked_seen))
        )
        evidence.selected = latest[2]
        evidence.selected_issued_at = _fmt(latest[0])
        return evidence
    evidence.selected = latest[2]
    evidence.selected_issued_at = _fmt(latest[0])
    return evidence


def fmt_value(moment) -> str:
    return _fmt(moment) if moment is not None else "no revocation"


def _publication_v7(
    report, authority, *, instant, publication, require_append_only, application=None, ordering=None
) -> None:
    """Use a verified append-only record, not just a signed endpoint response.

    The ordinary authority-state path asks whether a statement is current. It
    cannot establish that no later revocation was published elsewhere. This
    path only establishes the narrower fact that a bound revocation is inside an
    append-only record. A record with no revocation is not proof of absence, so
    the dimension stays ``not_established`` rather than becoming a PASS.
    """
    if not require_append_only:
        return
    if not isinstance(authority, dict):
        report.set(
            "revocation_status",
            NOT_ESTABLISHED,
            "the receipt carries no authority object, so there is no grant whose publication could be read",
        )
        return
    if instant is None:
        report.set(
            "revocation_status",
            NOT_ESTABLISHED,
            "there is no instant to compare with the append-only publication",
        )
        return
    if not publication.verified:
        report.set(
            "revocation_status",
            NOT_ESTABLISHED,
            "append-only revocation evidence was required and is not established: "
            + publication.reason,
            [f"publication_log_id={publication.log_id}"] if publication.log_id else [],
        )
        report.undecidable.append(
            "append-only revocation evidence was required and is not established: " + publication.reason
        )
        return
    if not publication.append_only:
        report.set(
            "revocation_status",
            NOT_ESTABLISHED,
            "the publication does not prove an append-only history: " + publication.reason,
        )
        report.undecidable.append("the publication does not prove an append-only history")
        return
    state = publication.statement
    if state is None:
        report.set(
            "revocation_status",
            NOT_ESTABLISHED,
            "the append-only record contains no bound statement that records a revocation at or "
            "before the instant; it does not prove that no revocation exists",
            [f"publication_checkpoint={publication.checkpoint_issued_at}"],
        )
        report.undecidable.append(
            "the append-only record contains no bound revocation statement; absence is not established"
        )
        return
    if state.revoked_at is not None:
        # The publication is the authority's record. Whether this verifier had
        # applied that withdrawal when it answered is a separate question, and
        # only its own signed application record answers it.
        verdict, basis, order_evidence, reason, order = revocation_applied.conclude(
            state.revoked_at,
            instant,
            application,
            "the append-only publication",
            **(ordering or {}),
        )
        evidence_lines = [
            f"publication_log_id={publication.log_id}",
            f"publication_checkpoint={publication.checkpoint_issued_at}",
            f"statement_issued_at={publication.statement_issued_at}",
        ] + order_evidence
        report.set("revocation_status", verdict, basis, evidence_lines)
        note_application(report, application, instant, order)
        if verdict == CONTRADICTED:
            report.failures.append(
                f"the withdrawal recorded at {_fmt(state.revoked_at)} in the append-only publication "
                f"had been applied by this verifier at or before the instant {_fmt(instant)}"
            )
        elif verdict == NOT_ESTABLISHED and reason:
            report.undecidable.append(f"{reason}: {basis}")
        if verdict == ESTABLISHED:
            return
        if verdict == NOT_ESTABLISHED:
            return
    report.set(
        "revocation_status",
        NOT_ESTABLISHED,
        "the append-only record contains a bound statement, but no revocation at or before the "
        "instant; a log snapshot does not prove that no later revocation exists",
        [f"publication_checkpoint={publication.checkpoint_issued_at}"],
    )
    report.undecidable.append(
        "the append-only record does not establish absence of a later revocation"
    )


def _revocation_v7(
    report,
    receipt,
    authority,
    *,
    instant,
    evidence,
    application=None,
    ordering=None,
) -> None:
    """Was the grant live, according to a statement the issuer did not write?"""
    if not isinstance(authority, dict):
        report.set(
            "revocation_status",
            NOT_ESTABLISHED,
            "the receipt carries no authority object, so there is no grant whose revocation could be read",
        )
        return
    reference = authority.get("revocation_ref")
    if not isinstance(reference, str) or not reference:
        report.set(
            "revocation_status",
            NOT_ESTABLISHED,
            "the grant names no revocation_ref, so no signed statement can be bound to it",
        )
        return
    if instant is None:
        report.set(
            "revocation_status",
            NOT_ESTABLISHED,
            "the grant names a statement and there is no instant to read its revocation against",
            [f"revocation_ref={reference}"],
        )
        return
    if evidence.considered == 0:
        report.set(
            "revocation_status",
            NOT_ESTABLISHED,
            "no signed authority-state statement was supplied, so the receiver has nothing to read that "
            "the issuer did not write",
            [f"revocation_ref={reference}"],
        )
        report.undecidable.append("no authority-state statement was supplied for the revocation question")
        return
    if evidence.conflict is not None:
        report.set("revocation_status", CONTRADICTED, evidence.conflict)
        report.failures.append(evidence.conflict)
        return
    state = evidence.selected
    if state is None:
        why = "; ".join(evidence.discarded) or "no statement qualified as evidence"
        report.set(
            "revocation_status",
            NOT_ESTABLISHED,
            "none of the supplied statements can answer whether the grant was live: " + why,
            [f"revocation_ref={reference}"],
        )
        report.undecidable.append("no supplied authority-state statement qualifies as evidence")
        return

    issued = parse_instant(state.document.get("issued_at"))
    evidence_lines = [f"revocation_ref={reference}", f"authority_state.issued_at={_fmt(issued)}"]
    evidence_lines.extend(f"not evidence: {line}" for line in evidence.discarded)
    if state.revoked_at is None:
        report.set(
            "revocation_status",
            ESTABLISHED,
            f"the authority's statement of record, issued at {_fmt(issued)} and named by the grant, "
            "records no revocation",
            evidence_lines,
        )
        return
    verdict, basis, order_evidence, reason, order = revocation_applied.conclude(
        state.revoked_at,
        instant,
        application,
        "the authority's statement of record",
        **(ordering or {}),
    )
    report.set("revocation_status", verdict, basis, evidence_lines + order_evidence)
    note_application(report, application, instant, order)
    if verdict == CONTRADICTED:
        report.failures.append(
            f"the withdrawal recorded at {_fmt(state.revoked_at)} had been applied by this verifier "
            f"at or before the instant {_fmt(instant)}"
        )
    elif verdict == NOT_ESTABLISHED and reason:
        report.undecidable.append(f"{reason}: {basis}")


def _policy_v7(report, receipt, authority, *, policy_document, unevaluated_scope) -> str | None:
    """Which rule governs, who chose it, and whether the evidence satisfies it."""
    issuer_policy = authority.get("policy") if isinstance(authority, dict) else None
    if not isinstance(issuer_policy, dict):
        report.set(
            "policy_compliance",
            NOT_ESTABLISHED,
            "the grant names no policy: the rule the decision was taken under is not in the evidence",
        )
        return None

    declared = issuer_policy.get("digest")
    name = issuer_policy.get("evaluate_authority_at")
    if not isinstance(name, str) or name not in POLICIES:
        report.set(
            "policy_compliance",
            NOT_ESTABLISHED,
            f"the grant names no readable evaluate_authority_at ({name!r}), so the rule it applied "
            "cannot be read",
            [f"policy_id={issuer_policy.get('policy_id')}"],
        )
        return None

    if policy_document is None:
        report.set(
            "policy_compliance",
            NOT_ESTABLISHED,
            f"the receipt names policy {issuer_policy.get('policy_id')!r} at {declared}, and the "
            "receiver holds no copy of that document, so its requirements cannot be checked",
            [f"policy.digest={declared}"],
        )
        return name

    computed = policy_digest(policy_document)
    if declared != computed:
        report.set(
            "policy_compliance",
            CONTRADICTED,
            "the policy the receipt names and the policy the receiver holds are different documents",
            [f"named={declared}", f"held={computed}"],
        )
        report.failures.append(
            f"receipt names policy {declared} and the supplied policy hashes to {computed}"
        )
        return name

    applied_name = policy_document.get("evaluate_authority_at", name)
    problems: list[str] = []
    gaps: list[str] = []
    if applied_name not in POLICIES:
        gaps.append(f"the policy names no readable evaluate_authority_at ({applied_name!r})")
    if policy_document.get("require_delegation_attestation") is True:
        if not isinstance(receipt.get("delegation"), list) or not receipt.get("delegation"):
            problems.append("the policy requires a delegation attestation and the receipt carries no chain")
    limit = policy_document.get("max_delegation_depth")
    if isinstance(limit, int) and isinstance(receipt.get("delegation"), list):
        if len(receipt["delegation"]) > limit:
            problems.append(
                f"the policy allows {limit} delegation link(s) and the receipt carries {len(receipt['delegation'])}"
            )
    if policy_document.get("require_revocation_evidence") is True:
        if not isinstance(authority.get("revocation_ref"), str):
            problems.append(
                "the policy requires revocation evidence and the grant names no revocation_ref"
            )
    if policy_document.get("unknown_scope_constraint") == "refuse" and unevaluated_scope:
        problems.append(
            "the policy refuses unevaluated scope constraints and this grant carries "
            + ", ".join(sorted(unevaluated_scope))
        )
    required_parameters = policy_document.get("required_action_parameters")
    if isinstance(required_parameters, list):
        action = receipt.get("action") if isinstance(receipt.get("action"), dict) else {}
        params = action.get("parameters") if isinstance(action.get("parameters"), dict) else {}
        missing = [param for param in required_parameters if param not in params]
        if missing:
            gaps.append(
                "the policy reads action parameters the receipt does not carry: " + ", ".join(missing)
            )

    if problems:
        report.set(
            "policy_compliance",
            CONTRADICTED,
            "the policy the receiver applies is not satisfied by this evidence",
            problems,
        )
        report.failures.extend(problems)
        return applied_name
    if gaps:
        report.set("policy_compliance", NOT_ESTABLISHED, "; ".join(gaps), gaps)
        report.undecidable.extend(gaps)
        return applied_name
    report.set(
        "policy_compliance",
        ESTABLISHED,
        f"the receiver holds policy {policy_document.get('policy_id')!r} at {computed}, it is the "
        f"document the receipt names, and its requirements are satisfied; it governs authority at "
        f"{applied_name}",
        [f"policy_id={policy_document.get('policy_id')}", f"policy.digest={computed}"],
    )
    return applied_name


def _admission_v7(report, authority, *, admission) -> None:
    if admission is None:
        report.set(
            "receiver_admission",
            NOT_ESTABLISHED,
            "the receiver supplied no admission policy, so whether this receiver admits the receipt is "
            "not a question this run asked",
        )
        report.admission = {"admitted": "not_established", "reason": "no admission policy supplied"}
        return
    problems: list[str] = []
    gaps: list[str] = []
    required = admission.get("required_dimensions")
    if isinstance(required, list):
        for name in required:
            claim = report.claims.get(name)
            if claim is None:
                gaps.append(f"the admission policy requires {name!r}, which is not a dimension here")
            elif claim.state == CONTRADICTED:
                problems.append(f"the admission policy requires {name} and it is contradicted")
            elif claim.state != ESTABLISHED:
                gaps.append(f"the admission policy requires {name} and it is {claim.state}")
    trusted = admission.get("trusted_authorizers")
    if isinstance(trusted, list) and trusted:
        authorizer_id = (authority or {}).get("authorizer_id")
        key_id = (authority or {}).get("authorizer_key_id")
        match = [
            entry
            for entry in trusted
            if isinstance(entry, dict)
            and entry.get("authorizer_id") == authorizer_id
            and entry.get("key_id") in (None, key_id)
        ]
        if not match:
            problems.append(
                f"the grant was issued by {authorizer_id!r} under {key_id!r}, and this receiver accepts "
                "neither that authorizer nor that key"
            )
    pinned = admission.get("required_policy_digest")
    if isinstance(pinned, str) and pinned:
        held = (authority or {}).get("policy")
        declared = held.get("digest") if isinstance(held, dict) else None
        if declared != pinned:
            problems.append(f"this receiver admits only policy {pinned}, and the grant names {declared}")
    if problems:
        report.set("receiver_admission", CONTRADICTED, "; ".join(problems), problems)
        report.failures.extend(problems)
        report.admission = {"admitted": "contradicted", "reasons": problems}
        return
    if gaps:
        report.set("receiver_admission", NOT_ESTABLISHED, "; ".join(gaps), gaps)
        report.undecidable.extend(gaps)
        report.admission = {"admitted": "not_established", "reasons": gaps}
        return
    report.set(
        "receiver_admission",
        ESTABLISHED,
        "every dimension this receiver requires is established, and the grant comes from an "
        "authorizer it accepts",
        [f"admission_id={admission.get('admission_id')}"],
    )
    report.admission = {"admitted": "established", "policy_id": admission.get("admission_id")}


def evaluate_v7(
    report: Report,
    receipt: dict,
    *,
    policy,
    evaluate_at,
    authority_state,
    keys,
    verifier,
    expected_payload_hash,
    admission_policy,
    policy_document,
    max_depth,
    identities=None,
    publication=None,
    publication_key=None,
    publication_log_id=None,
    require_append_only=False,
    publication_error=None,
    revocation_application=None,
    decision_commit=None,
    decision_problem=None,
    verifier_membership=None,
    verifier_checkpoint=None,
    verifier_keys=None,
    require_verifier_ordering=False,
) -> Report:
    """The thirteen questions a /7 receipt asks, in the order they must be asked."""
    report.dimensions = DIMENSIONS_V7
    # Ordering inputs, threaded to whichever revocation dimension asks. A
    # deployment that runs replicas passes them; a receiver that has none leaves
    # them empty and the ordering question is answered by the signed record
    # alone, or not at all.
    ordering = {
        "decision_commit": decision_commit,
        "decision_problem": decision_problem,
        "membership": verifier_membership,
        "verify": verifier,
        "keys": verifier_keys if verifier_keys is not None else keys,
        "checkpoint": verifier_checkpoint,
        "require_position": require_verifier_ordering,
    }
    # The receiver's own rule about key-to-principal binding. It is read here
    # rather than in the admission dimension because the chain is verified
    # before admission is asked, and a chain that cannot show whose keys signed
    # it is not one a receiver that requires binding should accept.
    require_identities = bool(
        isinstance(admission_policy, dict) and admission_policy.get("require_key_identity") is True
    )
    authority = receipt.get("authority") if isinstance(receipt.get("authority"), dict) else None

    issuer_policy = authority.get("policy") if isinstance(authority, dict) else None
    issuer_name = issuer_policy.get("evaluate_authority_at") if isinstance(issuer_policy, dict) else None
    if policy is not None:
        policy_name, policy_source = policy, "caller"
    elif isinstance(issuer_name, str) and issuer_name in POLICIES:
        policy_name, policy_source = issuer_name, "issuer"
    elif policy_document is not None:
        policy_name, policy_source = policy_document.get("evaluate_authority_at"), "receiver"
    else:
        policy_name, policy_source = POLICY_SIGNING, "default"
    report.policy = policy_name

    instant, why_missing, source = resolve_instant_v7(receipt, policy_name, evaluate_at)
    report.instant = _fmt(instant) if instant else None
    states = _as_states(authority_state)
    reference = authority.get("revocation_ref") if isinstance(authority, dict) else None
    evidence = select_authority_state(states, instant, reference, authority)
    statement = evidence.selected
    publication_evidence = verify_publication(
        publication,
        log_id=publication_log_id,
        key=publication_key,
        keys=keys,
        verifier=verifier,
        instant=instant,
        authority=authority,
    )
    if publication is None and publication_error:
        publication_evidence.reason = publication_error
    report.time = time_model(receipt, statement, instant, source, policy_name, policy_source)
    report.time["authority_state"] = {
        "supplied": evidence.considered,
        "selected_issued_at": evidence.selected_issued_at,
        "selected_source": getattr(statement, "source", None),
        "conflict": evidence.conflict,
        "not_evidence": evidence.discarded,
    }
    if require_append_only or publication is not None or publication_error:
        report.time["revocation_publication"] = publication_evidence.as_dict()

    _authority_v7(report, receipt, authority, instant=instant, keys=keys, verifier=verifier)
    _delegation_v7(
        report, receipt, authority, keys=keys, verifier=verifier, instant=instant, max_depth=max_depth,
        identities=identities, require_identities=require_identities,
    )
    chain = report.claims.get("delegation_validity")
    effective = None
    if chain is not None and chain.state == ESTABLISHED and isinstance(authority, dict):
        effective = _terminal_scope(receipt, authority)
    scope_verdict = _capability_v7(report, receipt, authority, effective_scope=effective)
    if require_append_only:
        _publication_v7(report, authority, instant=instant, publication=publication_evidence,
                        require_append_only=True, application=revocation_application, ordering=ordering)
    else:
        _revocation_v7(
            report,
            receipt,
            authority,
            instant=instant,
            evidence=evidence,
            application=revocation_application,
            ordering=ordering,
        )
    applied = _policy_v7(
        report, receipt, authority, policy_document=policy_document,
        unevaluated_scope=grants.unevaluable_constraints(
            effective if effective is not None else authority.get("scope")
        ),
    )
    if applied is not None and policy is None and applied != policy_name:
        # The policy the receiver holds governs; the instant follows it. Re-read
        # once rather than running the dimensions twice.
        policy_name = applied
        report.policy = applied
        instant, why_missing, source = resolve_instant_v7(receipt, policy_name, evaluate_at)
        report.instant = _fmt(instant) if instant else None
        evidence = select_authority_state(states, instant, reference, authority)
        statement = evidence.selected
        publication_evidence = verify_publication(
            publication,
            log_id=publication_log_id,
            key=publication_key,
            keys=keys,
            verifier=verifier,
            instant=instant,
            authority=authority,
        )
        if publication is None and publication_error:
            publication_evidence.reason = publication_error
        report.time = time_model(receipt, statement, instant, source, policy_name, policy_source)
        report.time["authority_state"] = {
            "supplied": evidence.considered,
            "selected_issued_at": evidence.selected_issued_at,
            "selected_source": getattr(statement, "source", None),
            "conflict": evidence.conflict,
            "not_evidence": evidence.discarded,
        }
        if require_append_only or publication is not None or publication_error:
            report.time["revocation_publication"] = publication_evidence.as_dict()
        _authority_v7(report, receipt, authority, instant=instant, keys=keys, verifier=verifier)
        _delegation_v7(
            report, receipt, authority, keys=keys, verifier=verifier, instant=instant, max_depth=max_depth,
            identities=identities, require_identities=require_identities,
        )
        if require_append_only:
            _publication_v7(report, authority, instant=instant, publication=publication_evidence,
                            require_append_only=True, application=revocation_application, ordering=ordering)
        else:
            _revocation_v7(
            report,
            receipt,
            authority,
            instant=instant,
            evidence=evidence,
            application=revocation_application,
            ordering=ordering,
        )
        chain = report.claims.get("delegation_validity")
        effective = None
        if chain is not None and chain.state == ESTABLISHED and isinstance(authority, dict):
            effective = _terminal_scope(receipt, authority)
        scope_verdict = _capability_v7(report, receipt, authority, effective_scope=effective)

    _status_consistency(report, receipt, instant)
    _expected_effect(report, receipt, expected_payload_hash)
    _observed_effect(report, receipt)
    application = revocation_application

    if instant is None:
        report.set("evaluation_time_validity", NOT_ESTABLISHED, why_missing or "no instant could be resolved")
        report.undecidable.append(why_missing or "no evaluation instant could be resolved")
    elif not isinstance(authority, dict):
        report.set(
            "evaluation_time_validity",
            NOT_ESTABLISHED,
            "the receipt carries no authority object, so there is no window to read at an instant",
        )
    elif require_append_only:
        if not publication_evidence.verified:
            report.set(
                "evaluation_time_validity",
                NOT_ESTABLISHED,
                "append-only publication evidence was required and is not established: "
                + publication_evidence.reason,
            )
            report.undecidable.append(
                "append-only publication evidence was required and is not established"
            )
        elif publication_evidence.statement is None:
            report.set(
                "evaluation_time_validity",
                NOT_ESTABLISHED,
                "the append-only record contains no bound statement at this instant; a log snapshot "
                "does not prove that no later revocation exists",
            )
            report.undecidable.append(
                "the append-only record contains no bound statement for the evaluation instant"
            )
        elif publication_evidence.statement.revoked_at is not None:
            verdict, basis, order_evidence, reason, order = revocation_applied.conclude(
                publication_evidence.statement.revoked_at,
                instant,
                application,
                "the append-only publication",
                **(ordering or {}),
            )
            report.set("evaluation_time_validity", verdict, basis, order_evidence)
            note_application(report, application, instant, order)
            if verdict == CONTRADICTED:
                report.failures.append(
                    f"the withdrawal recorded at {_fmt(publication_evidence.statement.revoked_at)} in "
                    f"the append-only publication had been applied by this verifier at or before the "
                    f"instant {_fmt(instant)}"
                )
            elif verdict == NOT_ESTABLISHED and reason:
                report.undecidable.append(f"{reason}: {basis}")
        else:
            report.set(
                "evaluation_time_validity",
                NOT_ESTABLISHED,
                "the append-only record contains a bound statement and no revocation at or before "
                "the instant; absence of a later revocation is not established",
                [f"instant={_fmt(instant)}"],
            )
            report.undecidable.append(
                "the append-only record does not establish absence of a later revocation"
            )
    elif statement is None or not statement.verified:
        # The issuer's own status field says what the gate believed; it cannot
        # also be the evidence that the gate was right.
        report.set(
            "evaluation_time_validity",
            NOT_ESTABLISHED,
            "no verified authority-state statement was supplied, so whether the grant was live at "
            f"{_fmt(instant)} is not answered by anything the issuer did not write",
            [f"instant={_fmt(instant)}"],
        )
    elif statement.revoked_at is not None:
        verdict, basis, order_evidence, reason, order = revocation_applied.conclude(
            statement.revoked_at,
            instant,
            application,
            "the bound authority-state statement",
            **(ordering or {}),
        )
        report.set("evaluation_time_validity", verdict, basis, order_evidence)
        note_application(report, application, instant, order)
        if verdict == CONTRADICTED:
            report.failures.append(
                f"the withdrawal recorded at {_fmt(statement.revoked_at)} had been applied by this "
                f"verifier at or before the instant {_fmt(instant)}"
            )
        elif verdict == NOT_ESTABLISHED and reason:
            report.undecidable.append(f"{reason}: {basis}")
    else:
        report.set(
            "evaluation_time_validity",
            ESTABLISHED,
            f"the grant's window and the signed statement both place the authority live at {_fmt(instant)}",
            [f"instant={_fmt(instant)}"],
        )

    _admission_v7(report, authority, admission=admission_policy)
    return report
