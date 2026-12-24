"""Authority, scope and delegation as algebra, not as prose.

A grant says who granted what to whom, over what scope, for how long. A
delegation chain is a sequence of grants where each one is supposed to narrow
the one above it. This module answers the three questions that chain raises --
does the child stay inside the parent, does the link hold together, and does a
scope cover a concrete action -- without knowing anything about receipts.

The attenuation rule is deliberately uniform and deliberately strict: every
constraint the *parent* carries must appear in the *child*, narrowed. Dropping a
constraint is widening, because the parent said "at most 5000" and the child
would say "no limit". A child may add a constraint the parent did not carry; the
parent was unbounded there, so bounding it is narrowing.

Unknown constraint names are compared for equality. A verifier that guesses at
the lattice of a constraint it has never seen would be inventing authority.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .canonical import canonical_bytes, sha256_hex

AUTHORITY_SCHEMA = "nti.authority/2"
DELEGATION_SCHEMA = "nti.delegation/1"

CAPABILITY_KEYS = ("capability", "capabilities")
# A scope names what it grants; an action names what it asks for. The draft uses
# "capability" on one side and "capability_id" on the other, so both are read
# here rather than making the difference between the two documents a trap.
ACTION_CAPABILITY_KEYS = ("capability", "capability_id", "capability_uri")
MAX_SUFFIX = "_max"
MIN_SUFFIX = "_min"
ONE_OF_SUFFIX = "_one_of"

DEFAULT_MAX_DEPTH = 8


def named_id(block: dict, field_name: str) -> str:
    """The content address of a grant or a link: everything but its signature."""
    body = {key: value for key, value in block.items() if key not in ("signature", field_name)}
    return "sha256:" + sha256_hex(canonical_bytes(body))


def capabilities(scope) -> set[str] | None:
    """The capability names a scope grants, or None when it names none."""
    if not isinstance(scope, dict):
        return None
    names: set[str] = set()
    single = scope.get("capability")
    if isinstance(single, str):
        names.add(single)
    elif isinstance(single, list):
        names.update(item for item in single if isinstance(item, str))
    plural = scope.get("capabilities")
    if isinstance(plural, list):
        names.update(item for item in plural if isinstance(item, str))
    return names or None


def action_capability(action) -> str | None:
    """The capability an action asks for, under any of the spellings the draft allows."""
    if not isinstance(action, dict):
        return None
    for key in ACTION_CAPABILITY_KEYS:
        value = action.get(key)
        if isinstance(value, str) and value:
            return value
    return None


def malformed_capability(scope) -> str | None:
    """Why a scope's capability field cannot be read, or None when it can.

    A field that is neither a name nor a list of names is not "no capability":
    it is a scope this verifier cannot read, and the two answers differ.
    """
    if not isinstance(scope, dict):
        return "the scope is not an object"
    for key in CAPABILITY_KEYS:
        if key not in scope:
            continue
        value = scope[key]
        if isinstance(value, str):
            continue
        if isinstance(value, list) and all(isinstance(item, str) for item in value):
            continue
        return f"scope[{key!r}] is {value!r}, which is neither a capability name nor a list of them"
    return None


def _constraint_lattice() -> tuple[str, ...]:
    return (MAX_SUFFIX, MIN_SUFFIX, ONE_OF_SUFFIX)


def _is_number(value) -> bool:
    """JSON numbers, excluding booleans: `True > False` is not a bound."""
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def narrows(parent_key: str, parent_value, child_value) -> tuple[bool, str]:
    """Whether one constraint value stays inside another of the same name."""
    if parent_key in CAPABILITY_KEYS:
        parent_set = set()
        for cand in (parent_value,):
            if isinstance(cand, str):
                parent_set.add(cand)
            elif isinstance(cand, list):
                parent_set.update(x for x in cand if isinstance(x, str))
        child_set = set()
        if isinstance(child_value, str):
            child_set.add(child_value)
        elif isinstance(child_value, list):
            child_set.update(x for x in child_value if isinstance(x, str))
        outside = child_set - parent_set
        if outside:
            return False, f"capability {sorted(outside)} is not granted by the parent"
        return True, ""

    if parent_key.endswith(MAX_SUFFIX):
        if not _is_number(parent_value) or not _is_number(child_value):
            return False, f"{parent_key} is not a number in both links"
        if child_value > parent_value:
            return False, f"{parent_key} widens from {parent_value} to {child_value}"
        return True, ""

    if parent_key.endswith(MIN_SUFFIX):
        if not _is_number(parent_value) or not _is_number(child_value):
            return False, f"{parent_key} is not a number in both links"
        if child_value < parent_value:
            return False, f"{parent_key} widens from {parent_value} to {child_value}"
        return True, ""

    if parent_key.endswith(ONE_OF_SUFFIX):
        parent_list = parent_value if isinstance(parent_value, list) else [parent_value]
        child_list = child_value if isinstance(child_value, list) else [child_value]
        outside = [x for x in child_list if x not in parent_list]
        if outside:
            return False, f"{parent_key} allows {outside}, which the parent does not"
        return True, ""

    if child_value != parent_value:
        return False, (
            f"{parent_key} differs between links and this verifier knows no lattice for it, "
            "so equality is required"
        )
    return True, ""


def scope_covers(parent, child) -> tuple[bool, list[str]]:
    """Whether `child` grants nothing `parent` did not grant.

    Two kinds of member, two rules. A *capability* set narrows by being a subset
    and widens by naming anything the parent did not name -- including when the
    parent named nothing at all, because a scope that grants no capability
    grants none. A *bound* narrows by being at least as strict, and dropping one
    widens, because the parent said "at most 5000" and the child would say
    nothing. Treating the capability set like a bound would let a child drop it
    (which narrows, fine) and treating it like an open member would let a child
    introduce one the grant never carried, which is escalation.
    """
    if not isinstance(parent, dict) or not isinstance(child, dict):
        return False, ["a scope is not an object, so one cannot be compared with the other"]
    for scope, name in ((parent, "parent"), (child, "child")):
        why = malformed_capability(scope)
        if why is not None:
            return False, [f"the {name} scope's capability field cannot be read: {why}"]

    problems: list[str] = []
    parents = capabilities(parent) or set()
    children = capabilities(child) or set()
    outside = children - parents
    if outside:
        problems.append(
            f"the child grants {sorted(outside)}, which the parent does not grant"
            + ("" if parents else " (the parent names no capability, so it grants none)")
        )

    for key, parent_value in parent.items():
        if key in CAPABILITY_KEYS:
            continue
        if key not in child:
            problems.append(
                f"the child drops {key!r}, which the parent bounded: dropping a bound widens the grant"
            )
            continue
        ok, why = narrows(key, parent_value, child[key])
        if not ok:
            problems.append(why)
    return not problems, problems


@dataclass
class ScopeVerdict:
    state: str
    reasons: list[str] = field(default_factory=list)
    unevaluated: list[str] = field(default_factory=list)
    evidence: list[str] = field(default_factory=list)


def unevaluable_constraints(scope) -> list[str]:
    """Constraint keys this verifier has no rule for, read from the scope alone.

    This is a property of the scope, not of the action. A receiver whose policy
    refuses unevaluable constraints is refusing a grant that carries a rule the
    receiver cannot check, whether or not this particular action happened to
    supply the parameter the rule reads.
    """
    if not isinstance(scope, dict):
        return []
    return sorted(
        key
        for key in scope
        if key not in CAPABILITY_KEYS
        and not key.endswith((MAX_SUFFIX, MIN_SUFFIX, ONE_OF_SUFFIX))
    )


def scope_admits(scope, capability_id: str | None, parameters) -> ScopeVerdict:
    """Whether a scope admits a concrete action.

    Three outcomes, because "allowed", "not allowed" and "this verifier cannot
    read the constraint" are three different answers to give a reader.
    """
    from .authorization import CONTRADICTED, ESTABLISHED, NOT_ESTABLISHED

    if not isinstance(scope, dict) or not scope:
        return ScopeVerdict(NOT_ESTABLISHED, ["the grant carries no scope, so it bounds nothing"])

    unreadable = malformed_capability(scope)
    if unreadable is not None:
        return ScopeVerdict(NOT_ESTABLISHED, [f"the grant's scope cannot be read: {unreadable}"])

    violations: list[str] = []
    unknowns: list[str] = []
    evidence: list[str] = []

    names = capabilities(scope)
    if names is None:
        # A scope that names no capability grants none. The action asks for one,
        # and the grant does not cover it: that is a contradiction between the
        # receipt's claim and its own evidence, not a missing document.
        violations.append(
            "the grant names no capability, so it grants none; the action asks for "
            f"{capability_id!r}"
        )
    elif capability_id is None:
        unknowns.append("the action names no capability_id, so the grant's capability cannot be compared")
    elif capability_id in names:
        evidence.append(f"capability {capability_id} is granted")
    else:
        violations.append(
            f"the grant covers {sorted(names)}, and the action asks for {capability_id}"
        )

    params = parameters if isinstance(parameters, dict) else {}

    for key, value in scope.items():
        if key in CAPABILITY_KEYS:
            continue
        base = None
        if key.endswith(MAX_SUFFIX):
            base, bound = key[: -len(MAX_SUFFIX)], "at most"
        elif key.endswith(MIN_SUFFIX):
            base, bound = key[: -len(MIN_SUFFIX)], "at least"
        elif key.endswith(ONE_OF_SUFFIX):
            base, bound = key[: -len(ONE_OF_SUFFIX)], "one of"
        if base is None:
            unknowns.append(f"constraint {key!r} is not one this verifier evaluates")
            continue
        if base not in params:
            unknowns.append(
                f"the grant bounds {base!r} ({key}), and the action carries no parameters, "
                "so the constraint cannot be checked"
            )
            continue
        actual = params[base]
        if key.endswith(ONE_OF_SUFFIX):
            allowed = value if isinstance(value, list) else [value]
            if actual in allowed:
                evidence.append(f"{base}={actual!r} is {bound} {allowed}")
            else:
                violations.append(f"the grant allows {base} to be {bound} {allowed}; the action used {actual!r}")
            continue
        if not _is_number(actual):
            unknowns.append(f"{base} in the action is not a number, so {key} cannot be compared")
            continue
        if key.endswith(MAX_SUFFIX):
            if _is_number(value) and actual <= value:
                evidence.append(f"{base}={actual} is {bound} {value}")
            elif _is_number(value):
                violations.append(f"the grant allows {base} {bound} {value}; the action used {actual}")
            else:
                unknowns.append(f"{key} is not a number in the grant")
        else:
            if _is_number(value) and actual >= value:
                evidence.append(f"{base}={actual} is {bound} {value}")
            elif _is_number(value):
                violations.append(f"the grant requires {base} {bound} {value}; the action used {actual}")
            else:
                unknowns.append(f"{key} is not a number in the grant")

    if violations:
        return ScopeVerdict(CONTRADICTED, violations, unknowns, evidence)
    if unknowns:
        return ScopeVerdict(NOT_ESTABLISHED, unknowns, unknowns, evidence)
    return ScopeVerdict(ESTABLISHED, [], [], evidence)


@dataclass
class ChainVerdict:
    state: str
    reasons: list[str] = field(default_factory=list)
    evidence: list[str] = field(default_factory=list)
    depth: int = 0
    terminal_subject: str | None = None
    # Key ids that signed a link and that the receiver's keyring does not bind
    # to a principal. A signature proves a key, not a name; a chain that names
    # its issuers needs the receiver to say which key belongs to whom.
    unbound_keys: list[str] = field(default_factory=list)
    # The scope the last link grants. Attenuation makes it a subset of the
    # grant's scope, so it is the *narrowest* bound the action must satisfy:
    # checking against the root would accept an action the chain had already
    # narrowed away.
    terminal_scope: dict | None = None


def verify_chain(
    authority: dict,
    delegation,
    *,
    verifier,
    keys: dict[str, bytes] | None,
    instant,
    actor: str | None,
    identities: dict[str, str] | None = None,
    require_identities: bool = False,
    max_depth: int = DEFAULT_MAX_DEPTH,
    fmt=lambda moment: str(moment),
) -> ChainVerdict:
    """Walk a delegation chain and say what it establishes.

    `keys` maps a key id to a public key. A key the caller did not supply is a
    gap, not a failure: the receiver has not configured that signer, which is a
    different statement from "this link is forged".
    """
    from .authorization import CONTRADICTED, ESTABLISHED, NOT_ESTABLISHED, parse_instant

    if not isinstance(delegation, list):
        return ChainVerdict(NOT_ESTABLISHED, ["the receipt carries no delegation array"])

    subject = authority.get("subject_id")
    if not isinstance(subject, str) or not subject:
        return ChainVerdict(
            NOT_ESTABLISHED,
            [
                "the authority names no subject_id: it says who granted it and not who received it, "
                "so no chain can be anchored at its foot"
            ],
        )

    if len(delegation) > max_depth:
        return ChainVerdict(
            CONTRADICTED,
            [f"the chain has {len(delegation)} links and the limit is {max_depth}"],
            depth=len(delegation),
        )

    evidence: list[str] = []
    failures: list[str] = []
    gaps: list[str] = []
    unbound: list[str] = []
    # A link this verifier cannot read stops the walk. What comes after it is
    # unknown, including where the chain ends, so no later question about the
    # chain can be answered from position alone.
    unreadable = False
    parent_scope = authority.get("scope")
    parent_expiry = parse_instant(authority.get("expires_at"))
    parent_id = authority.get("authorization_id")
    expected_issuer = subject
    seen_subjects = {subject}
    expected_parent = parent_id

    for index, link in enumerate(delegation):
        where = f"delegation[{index}]"
        if not isinstance(link, dict):
            failures.append(f"{where} is not an object")
            break
        if link.get("schema") != DELEGATION_SCHEMA:
            gaps.append(f"{where} declares schema {link.get('schema')!r}, not {DELEGATION_SCHEMA}")
            unreadable = True
            break

        issuer = link.get("issuer_id")
        if issuer != expected_issuer:
            failures.append(
                f"{where} is issued by {issuer!r} and the link above it delegated to {expected_issuer!r}: "
                "the chain is not continuous"
            )
            break

        if expected_parent is not None and link.get("parent_authorization_id") != expected_parent:
            failures.append(
                f"{where} names parent {link.get('parent_authorization_id')!r} and the grant above it "
                f"is {expected_parent!r}: the link is bound to a different parent"
            )
            break

        link_subject = link.get("subject_id")
        if not isinstance(link_subject, str) or not link_subject:
            gaps.append(f"{where} names no subject_id")
            unreadable = True
            break
        if link_subject in seen_subjects:
            failures.append(
                f"{where} delegates back to {link_subject!r}, which already appears above it: "
                "the chain contains a cycle"
            )
            break

        key_id = link.get("issuer_key_id")
        key = (keys or {}).get(key_id) if isinstance(key_id, str) else None
        signature = link.get("signature") if isinstance(link.get("signature"), dict) else {}
        if key is None:
            gaps.append(
                f"{where} is signed by {key_id!r}, and the receiver has supplied no key under that id"
            )
        elif verifier is None:
            gaps.append(f"{where} was not checked: no signature verifier was supplied")
        else:
            body = canonical_bytes({k: v for k, v in link.items() if k != "signature"})
            if not verifier(signature.get("alg"), key, signature.get("value") or "", body):
                failures.append(f"{where} does not verify under {key_id!r}")
                break
            evidence.append(f"{where}: signature verifies under {key_id}")
            # A verified signature says which key signed. It does not say whose
            # key it is. When the receiver's keyring answers that, the answer
            # must agree with the name the link claims, or one of them is wrong.
            registered = (identities or {}).get(key_id)
            if registered is not None and registered != issuer:
                failures.append(
                    f"{where} is issued by {issuer!r} and signed under {key_id!r}, which this "
                    f"receiver's keyring registers to {registered!r}: the key does not belong to "
                    "the principal the link names"
                )
                break
            if registered is None and key_id not in unbound:
                unbound.append(key_id)

        ok, problems = scope_covers(parent_scope, link.get("scope"))
        if not ok:
            failures.extend(f"{where}: {problem}" for problem in problems)
            break
        evidence.append(f"{where}: scope narrows the grant above it")

        link_expiry = parse_instant(link.get("expires_at"))
        if parent_expiry is not None and (link_expiry is None or link_expiry > parent_expiry):
            failures.append(
                f"{where} expires at {fmt(link_expiry)} and the grant above it expires at "
                f"{fmt(parent_expiry)}: a delegation may not outlive its parent"
            )
            break

        if instant is not None:
            start = parse_instant(link.get("issued_at"))
            if start is None or link_expiry is None:
                gaps.append(f"{where} has no readable validity window")
            elif instant < start or instant > link_expiry:
                failures.append(
                    f"{where} is valid {fmt(start)}..{fmt(link_expiry)} and the evaluation instant is "
                    f"{fmt(instant)}"
                )
                break

        seen_subjects.add(link_subject)
        expected_issuer = link_subject
        expected_parent = named_id(link, "delegation_id")
        parent_scope = link.get("scope")
        parent_expiry = link_expiry

    if failures:
        return ChainVerdict(CONTRADICTED, failures, evidence, len(delegation), expected_issuer, parent_scope, unbound)

    if unreadable:
        return ChainVerdict(NOT_ESTABLISHED, gaps, evidence, len(delegation), expected_issuer, parent_scope, unbound)

    if actor is None and delegation:
        gaps.append(
            "the receipt records no actor, so where the chain must end cannot be checked: the "
            "authority may have reached someone other than the principal that acted"
        )
        return ChainVerdict(NOT_ESTABLISHED, gaps, evidence, len(delegation), expected_issuer, parent_scope, unbound)

    if actor is not None and expected_issuer != actor:
        failures.append(
            f"the chain ends at {expected_issuer!r} and the action was taken by {actor!r}: "
            "the authority did not reach the principal that acted"
        )
        return ChainVerdict(CONTRADICTED, failures, evidence, len(delegation), expected_issuer, parent_scope, unbound)

    if require_identities and unbound:
        gaps.append(
            "this receiver requires every signer's key to be bound to a principal, and the keyring "
            "binds none to " + ", ".join(sorted(unbound))
        )

    if gaps:
        return ChainVerdict(NOT_ESTABLISHED, gaps, evidence, len(delegation), expected_issuer, parent_scope, unbound)

    evidence.insert(0, f"chain of {len(delegation)} link(s) ends at {expected_issuer!r}")
    return ChainVerdict(ESTABLISHED, [], evidence, len(delegation), expected_issuer, parent_scope, unbound)
