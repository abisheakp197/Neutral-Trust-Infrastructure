"""Three domains, one evidence protocol.

Organization-to-organization exchange, agent-to-agent delegation and
machine-to-machine reconciliation all produce the same object: an NTI receipt,
signed with ML-DSA-87, verified by `nti-conformance` in a separate process, and
read through the same layers. What differs between the domains is the authority
that sits beside the receipt and the observation that could confirm its effect,
not the cryptography.

The package deliberately contains no second receipt format. If a domain needs a
field the protocol does not have, that is a specification question, and the
answer belongs in `docs/three-domain-architecture.md` rather than in a private
extension here.
"""

from . import authorization, epistemics, receipts, replay, transport, trust, verify
from .epistemics import EffectClaim, Statement
from .verify import FAIL, INCONCLUSIVE, PASS, Layer, Result, verify_receipt

__all__ = [
    "FAIL",
    "INCONCLUSIVE",
    "PASS",
    "EffectClaim",
    "Layer",
    "Result",
    "Statement",
    "authorization",
    "epistemics",
    "receipts",
    "replay",
    "transport",
    "trust",
    "verify",
    "verify_receipt",
]
__version__ = "0.1.0"
