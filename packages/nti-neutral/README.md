# nti-neutral

A verifier that belongs to nobody.

Every agent-trust format ships its own verifier, and each verifier's author has a
reason for the answer it gives. That is fine for a vendor and useless for a buyer,
who ends up holding four green ticks that mean four different things. This package
does not try to become the reference for any of them. It runs each format's
verifier against one shared set of vectors and reports where they part company.

```
vectors  ->  adapter(format A, vendor 1)  ->  accept | reject | undecidable | unsupported
             adapter(format A, vendor 2)  ->
             adapter(format B, vendor 3)  ->
                                    |
                                    +-- mismatch      a verifier contradicted the vector
                                    +-- disagreement  two verifiers of one format differ
                                    +-- gap           one verifier, no second opinion
```

## Quick start

```bash
PYTHONPATH=packages/nti-neutral python3 -m nti_neutral --vectors interop/neutral-vectors
PYTHONPATH=packages/nti-neutral python3 -m nti_neutral --vectors interop/neutral-vectors --json
PYTHONPATH=packages/nti-neutral python3 -m nti_neutral --transition transition.json
```

Exit codes: `0` every verifier agreed with the vector, `1` a mismatch or a
disagreement, `2` gaps only, with `--fail-on-gap`. `64` and `65` are usage and a
malformed vector.

## What is in the matrix today

| Format | Verifiers | Status |
|---|---|---|
| `demo-jcs-ed25519` | two, independent | cross-checked |
| `demo-hmac-chain` | one | gap, and it is reported as one |
| `nti-wimse-receipt` | Python and TypeScript, no shared code | cross-checked when both are installed |

The `demo-` prefixes are deliberate. Those two formats are shapes, not standards:
one stands for "JCS bytes plus Ed25519", the other for "hash chain plus HMAC".
They exist so the harness can be exercised against formats whose answers are not
ours, and so the report has something to say about the two most common classical
designs. Adding a real vendor format means writing an adapter, not changing the
harness.

`nti-wimse-receipt` is the format this repository produces, and it is held to the
same rule as the others: both implementations are run as subprocesses, and an
implementation that is not installed is reported as a gap rather than counted as
agreement.

```bash
NTI_PYTHON_VERIFIER=/path/to/nti-conformance \
NTI_TS_VERIFIER=/path/to/nti-verify-ts/src/cli.ts \
PYTHONPATH=packages/nti-neutral python3 -m nti_neutral --vectors interop/neutral-vectors
```

## Vector format

```json
{
  "format": "demo-jcs-ed25519",
  "name": "jcs-ed25519-tampered",
  "expect": "reject",
  "why": "the decision was edited after signing",
  "document": { "...": "the artefact under test" },
  "context": { "keys": { "issuer-1": "<hex>" } }
}
```

`expect` is the answer the format's own documentation gives, and it is the only
standard in the file. `why` is not decoration: a vector without a stated reason is
a vector nobody can review, and the loader refuses files that omit it.

Regenerate the shipped set with `python3 packages/nti-neutral/tools/make_vectors.py`.
The generator is deterministic — fixed seeds, no clock — so a diff in the vectors
means someone changed a rule.

## Adding a format

```python
from nti_neutral.adapters.base import ACCEPT, REJECT, Adapter, Result

class TheirAdapter(Adapter):
    format = "their-format"
    name = "their-verifier"

    def handles(self, document):
        return isinstance(document, dict) and "their_field" in document

    def verify(self, document, context):
        ...
        return Result(ACCEPT, [], algorithm="ed25519", quantum_safe=False)
```

Register it in `nti_neutral/adapters/__init__.py`. Nothing else changes, and no
adapter is privileged: the harness scores every adapter of a format against the
same vector, including the one written by the people who wrote the vector.

## Key rotation

`nti_neutral/transition.py` verifies a statement signed by the old key *and* the
new one, so a rotation cannot be claimed by whoever holds only one of them. The
statement names each side's algorithm, which is what makes a classical-to-post-quantum
migration expressible in the same object.

What it proves: both key holders endorsed the change, and the effective date is
inside what they signed. What it does not prove: that the endorsement happened
when it says. A transition that is not anchored in a receipt log can be backdated
by anyone holding both keys.

## Scope

Nothing here decides which format should win, and no output ranks formats against
each other. The report says what each verifier answered, where they differ, and
where only one of them is speaking.

Not implemented: a network service, a database of vectors by URL, or any notion of
a "score" that would let one format's marketing team quote this suite.
