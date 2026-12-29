"""One verification path for three domains.

The receipt layers are not re-implemented here. A consumer runs `nti-conformance`
as a separate process, which is the only way "independent verification" means
anything: if this module imported the verifier and called it in-process, a bug in
one would be invisible to the other.

Around that call sit four layers the conformance tool deliberately does not own,
because each is a decision of the receiving party rather than a property of the
bytes:

    issuer_trust    is this the party I accept, under a key valid at signing
    effect_binding  does the receipt commit to the effect that was authorised
    authorization   did an authority that predates the run permit this step
    replay          have I already acted on this receipt

The final verdict is the most severe of the layers. An unknown never becomes a
PASS, and a failure never softens into INCONCLUSIVE because something else was
also unknown.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from nti_conformance.canonical import DuplicateKeyError, canonical_bytes, loads_strict, sha256_hex

import nti_algorithms  # noqa: E402

from . import authorization as authorization_layer
from . import receipts as receipt_layer
from . import replay as replay_layer
from . import trust as trust_layer
from .epistemics import EffectClaim, PromotionError

PASS, FAIL, INCONCLUSIVE = "PASS", "FAIL", "INCONCLUSIVE"
# A layer state, never an overall verdict: a layer that was not reached has no
# answer, and an unasked question is not a favourable one.
NOT_EVALUATED = "NOT EVALUATED"
# A layer the receipt asks nothing of. "PASS" there would claim an answer to a
# question nobody put, so the verifier says what happened instead.
NOT_APPLICABLE = "NOT APPLICABLE"
# Why an overall INCONCLUSIVE came out that way.
NOT_EVALUABLE = "NOT_EVALUABLE"
STALE = "STALE"
# Ranked with PASS: a layer nobody asked about neither raises nor lowers the
# worst answer.
LAYER_SEVERITY = {PASS: 0, NOT_APPLICABLE: 0, NOT_EVALUATED: 1, INCONCLUSIVE: 2, FAIL: 3}
# Layer states collapse into the three overall verdicts here, in one place.
OVERALL_FROM_LAYER = {
    PASS: PASS,
    NOT_APPLICABLE: PASS,
    NOT_EVALUATED: INCONCLUSIVE,
    INCONCLUSIVE: INCONCLUSIVE,
    FAIL: FAIL,
}
SEVERITY = {PASS: 0, INCONCLUSIVE: 1, FAIL: 2}
REPORT_SCHEMA = "nti.three-domain.verdict/1"

EXIT_VERIFIED, EXIT_REJECTED, EXIT_INCONCLUSIVE, EXIT_USAGE = 0, 1, 2, 64


class MalformedEvidence(ValueError):
    """The input is not a receipt this tool can read; that is not a finding."""


def combine(*verdicts: str) -> str:
    """The most severe layer state, for callers that report layers, not verdicts."""
    return max(verdicts, key=LAYER_SEVERITY.__getitem__)


def overall(*layers: str) -> str:
    """Collapse layer states into the three-valued overall evidence verdict."""
    if not layers:
        return INCONCLUSIVE
    return max((OVERALL_FROM_LAYER[state] for state in layers), key=SEVERITY.__getitem__)


def conformance_command() -> list[str]:
    """How to run the independent verifier, in order of preference."""
    explicit = os.environ.get("NTI_CONFORMANCE")
    if explicit:
        return [explicit]
    found = shutil.which("nti-conformance")
    if found:
        return [found]
    return [sys.executable, "-m", "nti_conformance.cli"]


@dataclass
class Layer:
    name: str
    verdict: str
    reasons: list[str] = field(default_factory=list)
    detail: dict = field(default_factory=dict)

    def as_dict(self):
        return {"verdict": self.verdict, "reasons": list(self.reasons), "detail": dict(self.detail)}


@dataclass
class Result:
    domain: str
    receipt_id: str | None
    issuer: str | None
    layers: list[Layer]
    evidence: dict
    report_path: str | None = None

    @property
    def final(self) -> str:
        """The overall evidence verdict: PASS, FAIL or INCONCLUSIVE.

        A layer that was never reached makes the evidence INCONCLUSIVE, with
        NOT_EVALUABLE in `reasons`; it never becomes a fourth overall word.
        """
        return overall(*[layer.verdict for layer in self.layers])

    @property
    def reasons(self) -> list[str]:
        """Why the overall verdict came out as it did, as codes."""
        codes: list[str] = []
        if any(layer.verdict == NOT_EVALUATED for layer in self.layers):
            codes.append(NOT_EVALUABLE)
        elif self.final == INCONCLUSIVE:
            codes.append(NOT_EVALUABLE)
        carried = {code for layer in self.layers for code in layer.detail.get("reasons") or []}
        if STALE in carried:
            codes.insert(0, STALE)
        return codes

    @property
    def exit_code(self) -> int:
        return {
            PASS: EXIT_VERIFIED,
            FAIL: EXIT_REJECTED,
            INCONCLUSIVE: EXIT_INCONCLUSIVE,
        }[self.final]

    @property
    def decision(self) -> str:
        """The receiving system's policy answer, derived from the evidence verdict."""
        return "accept" if self.final == PASS else "reject"

    def layer(self, name: str) -> Layer | None:
        return next((item for item in self.layers if item.name == name), None)

    def as_dict(self):
        return {
            "schema": REPORT_SCHEMA,
            "domain": self.domain,
            "receipt_id": self.receipt_id,
            "issuer": self.issuer,
            "final_verdict": self.final,
            # Why the verdict came out as it did, as codes. Present even when
            # empty, so a caller reads one key rather than inferring absence.
            "reasons": self.reasons,
            "exit_code": self.exit_code,
            "policy": {
                "decision": self.decision,
                "why": "the evidence verdict is the policy input; this tool does not decide what "
                "the receiver does next",
            },
            "layers": {layer.name: layer.as_dict() for layer in self.layers},
            "evidence": self.evidence,
        }

    def save(self, path: str | Path) -> Path:
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(self.as_dict(), indent=2, sort_keys=True) + "\n", encoding="utf-8")
        self.report_path = str(target)
        return target

    def render(self, stream=sys.stdout) -> None:
        print(f"{self.final}: {self.domain} receipt={self.receipt_id}", file=stream)
        if self.issuer:
            print(f"  issuer: {self.issuer}", file=stream)
        for layer in self.layers:
            print(f"  {layer.name}: {layer.verdict}", file=stream)
            for reason in layer.reasons:
                marker = "FAIL" if layer.verdict == FAIL else "?" if layer.verdict == INCONCLUSIVE else "note"
                print(f"    {marker} {reason}", file=stream)
        effect = self.evidence.get("effect")
        if effect:
            print(f"  effect: {effect.get('status')}", file=stream)
            for observation in effect.get("observations", []):
                print(
                    f"    observed by {observation.get('source')} ({observation.get('basis')}): "
                    f"{observation.get('text')}",
                    file=stream,
                )


def load_receipt(path: str | Path) -> dict:
    raw = Path(path).read_text(encoding="utf-8")
    try:
        receipt = loads_strict(raw)
    except DuplicateKeyError as exc:
        raise MalformedEvidence(f"{path} carries {exc.key!r} twice: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise MalformedEvidence(f"{path} is not JSON: {exc}") from exc
    if not isinstance(receipt, dict):
        raise MalformedEvidence(f"{path} is not a JSON object")
    return receipt


def run_conformance(receipt_path: Path, public_key_hex: str, extra: list[str] | None = None) -> dict:
    """Run the independent verifier and return its JSON report.

    A non-zero exit is not an error here: the tool exits 1 for FAIL and 2 for
    INCONCLUSIVE, and both are answers. Only a usage or data error, or output
    that is not JSON, means the verifier did not answer.
    """
    command = [
        *conformance_command(),
        "--receipt", str(receipt_path),
        "--public-key", public_key_hex,
        "--json",
        *(extra or []),
    ]
    completed = subprocess.run(command, capture_output=True, text=True, timeout=300)
    if completed.returncode in (64, 65):
        raise MalformedEvidence(
            f"the verifier refused the input ({completed.returncode}): "
            f"{(completed.stderr or completed.stdout).strip().splitlines()[0]}"
        )
    try:
        return json.loads(completed.stdout)
    except json.JSONDecodeError as exc:
        raise MalformedEvidence(
            f"the verifier produced no JSON (exit {completed.returncode}): "
            f"{(completed.stderr or completed.stdout).strip()[:300]}"
        ) from exc


def verify_signature(*, public_key_hex: str, message: bytes, signature_hex: str,
                     algorithm: str = "ML-DSA-87") -> dict:
    """Check a bare signature with the independent verifier.

    Observations and authorisations are not receipts, so they are not checked by
    the receipt rules. They still have to be checked by something the producer
    did not write, which is this call.
    """
    with tempfile.TemporaryDirectory() as directory:
        message_path = Path(directory) / "message.bin"
        message_path.write_bytes(message)
        completed = subprocess.run(
            [
                *conformance_command(),
                "--alg", algorithm,
                "--public-key", public_key_hex,
                "--signature", signature_hex,
                "--message", str(message_path),
                "--json",
            ],
            capture_output=True, text=True, timeout=300,
        )
        if completed.returncode in (64, 65):
            raise MalformedEvidence(
                f"the verifier refused the input ({completed.returncode}): "
                f"{(completed.stderr or completed.stdout).strip().splitlines()[0]}"
            )
        try:
            return json.loads(completed.stdout)
        except json.JSONDecodeError as exc:
            raise MalformedEvidence(f"the verifier produced no JSON: {completed.stderr.strip()[:300]}") from exc


PERMISSION_SCHEMA = "nti.authority/1"
# The scope members this verifier evaluates. One name, and only because the
# action carries the same name and equality is the whole question. Anything else
# an authoriser puts in a scope is committed to by the Merkle root and reported
# as unevaluated, rather than guessed at.
EVALUATED_SCOPE_MEMBERS = ("capability_id",)


def permission_layer(receipt: dict, trust_store: dict) -> list[Layer]:
    """Whether the /5 authority slot permits the effect the receipt commits to.

    The integrity layer can say the root covers an authority block and that the
    block is well formed. It cannot say the block was signed by anyone the
    receiver trusts, because that needs a key the receipt does not carry. This
    does that, and then compares the effect: a receipt for an effect the
    authoriser did not approve is a contradiction, not a gap.
    """
    wants_authority = bool(trust_store.get("authorizers")) or bool(
        trust_store.get("require_authority")
    )
    if receipt.get("schema") != "nti.receipt.pq/5":
        if not wants_authority:
            # Nothing asked for this layer, so it is not applicable rather than
            # unknown. A /4 receipt that nobody asked to be authorised stays /4.
            return []
        return [
            Layer(
                "permission",
                INCONCLUSIVE,
                [
                    f"this is a {receipt.get('schema')} receipt: it has no authority slot, so the "
                    "permission behind it is not in the signed evidence at all"
                ],
                {"schema": receipt.get("schema")},
            )
        ]

    authority = receipt.get("authority") or {}
    authorizers = trust_store.get("authorizers") or []
    effect = (receipt.get("action") or {}).get("payload_hash")
    failures: list[str] = []
    unknowns: list[str] = []

    approved = authority.get("approved_effect_digest")
    if approved != effect:
        failures.append(
            f"the authority approves effect {approved}, the receipt commits to {effect}: "
            "the action is not the effect anyone permitted"
        )

    if authority.get("schema") != PERMISSION_SCHEMA:
        unknowns.append(f"authority schema is {authority.get('schema')!r}, not {PERMISSION_SCHEMA}")

    issued_at = _timestamp(receipt.get("issued_at"))
    authorized_at = _timestamp(authority.get("authorized_at"))
    expires_at = _timestamp(authority.get("expires_at"))
    if authorized_at is None:
        unknowns.append("authority.authorized_at is not a timestamp, so its window cannot be read")
    elif issued_at is not None and issued_at < authorized_at:
        failures.append(
            f"the receipt was issued at {receipt.get('issued_at')}, before the authority was "
            f"granted at {authority.get('authorized_at')}"
        )
    if authority.get("expires_at") is not None:
        if expires_at is None:
            unknowns.append("authority.expires_at is not a timestamp")
        elif issued_at is not None and issued_at > expires_at:
            failures.append(
                f"the receipt was issued at {receipt.get('issued_at')}, after the authority "
                f"expired at {authority.get('expires_at')}"
            )

    named = [
        entry
        for entry in authorizers
        if entry.get("authorizer_id") == authority.get("authorizer_id")
    ]
    if not named:
        unknowns.append(
            f"the receiver names no authoriser {authority.get('authorizer_id')!r}, so the "
            "authority's own signature was not checked against anyone it trusts"
        )
    else:
        key = next(
            (k for k in named[0].get("keys", []) if k.get("key_id") == authority.get("authorizer_key_id")),
            None,
        )
        if key is None:
            failures.append(
                f"the authority was signed with {authority.get('authorizer_key_id')}, which is "
                f"not a key of {authority.get('authorizer_id')!r}"
            )
        else:
            signature = authority.get("signature") or {}
            material = key.get("public_key_hex") or key.get("public_key")
            try:
                checker = nti_algorithms.verifier(signature.get("alg"), material)
                body = canonical_bytes(
                    {name: value for name, value in authority.items() if name != "signature"}
                )
                if not checker.verify(body, signature.get("value", "")):
                    failures.append(
                        f"the authority's {signature.get('alg')} signature does not verify: the "
                        "block was edited after it was authorised"
                    )
            except (nti_algorithms.UnknownAlgorithm, nti_algorithms.AlgorithmUnavailable) as error:
                unknowns.append(f"the authority's signature cannot be checked: {error}")

    scope = authority.get("scope") if isinstance(authority.get("scope"), dict) else {}
    action = receipt.get("action") or {}
    for member in EVALUATED_SCOPE_MEMBERS:
        if member in scope and scope[member] != action.get(member):
            failures.append(
                f"the authority's scope names {member} {scope[member]!r}, the receipt acts as "
                f"{action.get(member)!r}"
            )
    unevaluated = [member for member in scope if member not in EVALUATED_SCOPE_MEMBERS]
    if unevaluated:
        unknowns.append(
            f"the authority's scope names {', '.join(sorted(unevaluated))}, which this verifier "
            "does not evaluate: the root covers the scope, so it cannot be edited, but whether "
            "the effect falls inside it is not decided here"
        )
    detail = {
        "authorization_id": authority.get("authorization_id"),
        "authorizer_id": authority.get("authorizer_id"),
        "approved_effect_digest": approved,
        "signed_effect_digest": effect,
        "scope": scope,
        "scope_evaluated": [member for member in scope if member in EVALUATED_SCOPE_MEMBERS],
        "scope_unevaluated": unevaluated,
    }

    verdict = FAIL if failures else (PASS if not unknowns else INCONCLUSIVE)
    return [Layer("permission", verdict, failures + unknowns, detail)]


def _timestamp(value) -> "datetime | None":
    from datetime import datetime, timezone

    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def verify_receipt(
    *,
    receipt_path: str | Path,
    trust_store: dict,
    domain: str,
    expected_effect: str | None = None,
    replay_store: replay_layer.ReplayStore | None = None,
    authorization_request: dict | None = None,
    effect_description: str = "",
    observer: str | None = None,
    observed_effect_digest: str | None = None,
) -> Result:
    """Verify one receipt for one domain, with the layers that domain needs."""
    receipt_path = Path(receipt_path)
    receipt = load_receipt(receipt_path)
    receipt_id = receipt.get("receipt_id")
    issuer = receipt_layer.issuer_of(receipt)
    layers: list[Layer] = []

    resolution = trust_layer.resolve(
        trust_store, issuer, receipt.get("signing_key_id"), receipt.get("issued_at")
    )
    if not resolution.ok:
        layers.append(
            Layer(
                "issuer_trust",
                FAIL,
                [f"{resolution.reason}: {resolution.detail}"],
                {"policy_id": trust_store.get("policy_id"), "key_id": receipt.get("signing_key_id")},
            )
        )
        # Without a trusted key there is no key to verify with. Reporting a
        # signature verdict anyway would imply the bytes had been checked
        # against an accepted party, which is exactly what is missing.
        layers.append(
            Layer("integrity", INCONCLUSIVE, ["no accepted key to verify this receipt with"])
        )
        return _finish(domain, receipt, receipt_id, issuer, layers, effect_description, observer, observed_effect_digest)

    key = resolution.key
    layers.append(
        Layer(
            "issuer_trust",
            PASS,
            [resolution.detail] if resolution.detail else [],
            {
                "policy_id": trust_store.get("policy_id"),
                "issuer_id": resolution.issuer_id,
                "key_id": key.key_id,
                "key_status": key.status,
            },
        )
    )

    extra = ["--expected-payload-hash", expected_effect] if expected_effect else []
    try:
        report = run_conformance(receipt_path, key.public_key.hex(), extra)
    except MalformedEvidence as exc:
        layers.append(Layer("integrity", INCONCLUSIVE, [str(exc)]))
        return _finish(domain, receipt, receipt_id, issuer, layers, effect_description, observer, observed_effect_digest)

    # The verifier names the key it was given; if that does not match the key
    # this receipt claims, the receipt is pointing at a different signer.
    if receipt.get("signing_key_id") and receipt["signing_key_id"] != key.key_id:
        layers.append(
            Layer("issuer_trust", FAIL, [f"{trust_layer.KEY_MISMATCH}: receipt says "
                                          f"{receipt['signing_key_id']}, trusted key is {key.key_id}"])
        )

    for name in ("integrity", "authority", "anchor", "clearing"):
        verdict = report.get(f"{name}_verdict")
        if verdict is None:
            continue
        reasons = list(report.get(name, {}).get("failures") or []) + list(
            report.get(name, {}).get("undecidable") or []
        )
        # The verifier's own reason codes travel with the layer, so this module
        # reports the same cause the verifier did rather than re-deriving one.
        layers.append(
            Layer(
                name,
                verdict,
                reasons,
                {"from": "nti-conformance", "reasons": list(report.get("reasons") or [])},
            )
        )

    layers.extend(permission_layer(receipt, trust_store))

    if expected_effect:
        verdict = report.get("integrity_verdict", INCONCLUSIVE)
        layers.append(
            Layer(
                "effect_binding",
                verdict if verdict == FAIL else (PASS if verdict == PASS else INCONCLUSIVE),
                [] if verdict == PASS else ["the authorised effect and the signed effect are compared "
                                            "by the verifier; see the integrity layer"],
                {"expected": expected_effect, "signed": receipt.get("action", {}).get("payload_hash")},
            )
        )

    if authorization_request is not None:
        binding = authorization_layer.bind(
            receipt=receipt,
            authorizations_presented=authorization_request.get("authorizations"),
            signers=authorization_request.get("signers") or [],
            principal=authorization_request["principal"],
            contract_id=authorization_request["contract_id"],
            arguments=authorization_request["arguments"],
            now_ms=int(authorization_request["now_ms"]),
            used=authorization_request.get("used") or (),
            require_post_quantum=bool(authorization_request.get("require_post_quantum")),
        )
        layers.append(
            Layer(
                "authorization",
                binding.verdict,
                [f"{binding.why}: {binding.detail}"] if (binding.why and binding.detail) else
                ([binding.why] if binding.why else []),
                {
                    "authorization_id": binding.authorization_id,
                    "expected_effect": binding.effect_digest,
                },
            )
        )

    if replay_store is not None:
        # A store that can claim does the check and the write in one statement.
        # Anything else keeps the older two-step behaviour, which is correct for
        # a single process and is why `claim` exists.
        claim = getattr(replay_store, "claim", None)
        if claim is not None:
            observation = claim(receipt, domain=domain)
        else:
            observation = replay_store.check(receipt)
        if observation.outcome == replay_layer.ID_REUSE:
            layers.append(
                Layer(
                    "replay",
                    FAIL,
                    [
                        f"id_reuse: {receipt_id} was already accepted with different content "
                        f"({observation.first_digest[:16]}… then {observation.seen_digest[:16]}…); "
                        "one of the two is not what its issuer signed"
                    ],
                )
            )
        elif observation.is_replay:
            if replay_store.policy == "reject":
                layers.append(Layer("replay", FAIL, [f"replay: {receipt_id} was already accepted"]))
            elif replay_store.policy == "warn":
                layers.append(Layer("replay", PASS, [f"replay: {receipt_id} was already accepted "
                                                     "(policy warn, verdict unchanged)"]))
        else:
            layers.append(Layer("replay", PASS, [], {"first_seen": True}))
            if claim is None:
                replay_store.remember(receipt)
            replay_store.save()

    return _finish(domain, receipt, receipt_id, issuer, layers, effect_description, observer, observed_effect_digest)


def _finish(domain, receipt, receipt_id, issuer, layers, description, observer, observed_digest) -> Result:
    effect = EffectClaim(
        digest=receipt.get("action", {}).get("payload_hash", ""),
        asserted_by=issuer or "(unstated)",
        description=description,
    )
    if observer and observed_digest:
        if observed_digest != effect.digest:
            layers.append(
                Layer(
                    "observation",
                    FAIL,
                    [
                        f"the observer reports effect {observed_digest}, the receipt commits to "
                        f"{effect.digest}: the two describe different operations"
                    ],
                )
            )
        else:
            try:
                effect.observe(
                    text=f"observed the effect digest {observed_digest}", source=observer
                )
            except PromotionError as exc:
                # An observation from the interested party is not an observation.
                # It is refused loudly rather than quietly counted as agreement.
                layers.append(Layer("observation", INCONCLUSIVE, [str(exc)]))
    return Result(
        domain=domain,
        receipt_id=receipt_id,
        issuer=issuer,
        layers=layers,
        evidence={
            "effect": effect.as_dict(),
            "receipt_digest": sha256_hex(canonical_bytes(receipt)),
            "signature_algorithm": (receipt.get("signature") or {}).get("alg"),
        },
    )
