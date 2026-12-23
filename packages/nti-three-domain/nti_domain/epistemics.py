"""What a statement rests on, kept apart from what it says.

The three domains share one failure mode: a valid signature gets read as proof
that an operation was permitted, or that something happened in the world. A
signature proves that a key signed bytes. Everything else is a separate claim
with a separate basis, and this module exists so that no code in this package can
quietly promote one to another.

Four bases, in ascending order of what a stranger can check:

    provider_claim              the party with an interest says so
    independent_observation     another party's record says so
    cryptographic_verification  anyone holding the bytes and a key can recompute it
    policy                      this deployment decided to accept it

`confirmed` is true only when an effect is backed by an observation that is not
the provider's. A provider asserting its own delivery is a claim, however well
signed, and the type says so.
"""

from __future__ import annotations

from dataclasses import dataclass, field

PROVIDER_CLAIM = "provider_claim"
INDEPENDENT_OBSERVATION = "independent_observation"
CRYPTOGRAPHIC = "cryptographic_verification"
POLICY = "policy"

BASES = (PROVIDER_CLAIM, INDEPENDENT_OBSERVATION, CRYPTOGRAPHIC, POLICY)
CONFIRMING_BASES = (INDEPENDENT_OBSERVATION, CRYPTOGRAPHIC)


class PromotionError(ValueError):
    """Raised when a claim is asked to stand for more than its basis allows."""


@dataclass(frozen=True)
class Statement:
    text: str
    basis: str
    source: str | None = None

    def __post_init__(self):
        if self.basis not in BASES:
            raise PromotionError(f"{self.basis!r} is not one of {BASES}")

    def as_dict(self):
        return {"text": self.text, "basis": self.basis, "source": self.source}


@dataclass
class EffectClaim:
    """One asserted effect, and the observations that could establish it.

    `digest` is what the receipt commits to. `asserted_by` is who says it
    happened. The claim is confirmed only by an observation from someone else.
    """

    digest: str
    asserted_by: str
    description: str = ""
    observations: list[Statement] = field(default_factory=list)

    def observe(self, text: str, source: str, basis: str = INDEPENDENT_OBSERVATION) -> Statement:
        if basis not in CONFIRMING_BASES:
            raise PromotionError(
                f"an observation must be independent or cryptographic, not {basis!r}"
            )
        if source == self.asserted_by:
            raise PromotionError(
                f"{source} cannot independently observe its own effect; that is still a claim"
            )
        statement = Statement(text=text, basis=basis, source=source)
        self.observations.append(statement)
        return statement

    @property
    def confirmed(self) -> bool:
        return bool(self.observations)

    @property
    def status(self) -> str:
        return "confirmed_by_observation" if self.confirmed else "provider_claim_only"

    def as_dict(self):
        return {
            "digest": self.digest,
            "description": self.description,
            "asserted_by": self.asserted_by,
            "status": self.status,
            "confirmed": self.confirmed,
            "observations": [item.as_dict() for item in self.observations],
        }


def claim(text: str, source: str) -> Statement:
    return Statement(text=text, basis=PROVIDER_CLAIM, source=source)


def verified(text: str, source: str) -> Statement:
    return Statement(text=text, basis=CRYPTOGRAPHIC, source=source)
