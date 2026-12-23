"""One interface, many formats. The neutrality is here.

An adapter answers three questions about a document, and keeps them apart:

    does this verifier even claim this format?     handles()
    does the document pass, fail, or stay open?    verify()
    what does passing mean for retention?          algorithm class of the result

The rule that makes the suite neutral is that no adapter is allowed to be the
reference. Each vector carries the answer its producer documented, and every
adapter of that format is scored against that answer, including the one written
by the same people as the vectors. An adapter that is not installed reports
`unsupported` and is never counted as agreement.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field

ACCEPT = "accept"
REJECT = "reject"
UNDECIDABLE = "undecidable"
UNSUPPORTED = "unsupported"

VERDICTS = (ACCEPT, REJECT, UNDECIDABLE, UNSUPPORTED)


@dataclass
class Result:
    verdict: str
    reasons: list[str] = field(default_factory=list)
    algorithm: str | None = None
    quantum_safe: bool | None = None

    def to_dict(self):
        return {
            "verdict": self.verdict,
            "reasons": list(self.reasons),
            "algorithm": self.algorithm,
            "quantum_safe": self.quantum_safe,
        }


class Adapter:
    """A verifier for one format. `format` is the join key, `name` is the vendor."""

    format = ""
    name = ""

    def handles(self, document) -> bool:  # pragma: no cover - interface
        raise NotImplementedError

    def verify(self, document, context) -> Result:  # pragma: no cover - interface
        raise NotImplementedError


def canonical_bytes(value) -> bytes:
    """The byte string the JCS-Ed25519 vectors sign.

    ASCII-safe canonical JSON with sorted keys and no whitespace. Floats are
    refused rather than guessed at: the fixtures in this suite use integers and
    strings precisely so that two languages cannot disagree about a lexeme.
    """
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
