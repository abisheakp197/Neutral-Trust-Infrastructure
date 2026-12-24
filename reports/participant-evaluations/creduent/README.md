# IDevSec — Creduent and NTI: the canonicalisation question, measured

Participant: IDevSec / Creduent (Kanishka Kanojia). Creduent publishes signed `creduent.json`
identity documents (Ed25519 over **RFC 8785 JCS** bytes, signature Base64), binds them to a domain
by a `_creduent.{domain}` DNS TXT record, and registers them with an attestation registry whose
revocation model returns `level: revoked` / `410 Gone`.

Read from `SPEC.md` at `idevsec/creduent` commit `7cf0f13` (2026-12-21T03:17:24+05:30). No
Creduent SDK was installed and no Creduent-signed document was used; the identity documents here
are written to the shape their `SPEC.md` describes and say so in the file.

## 1. The finding: two canonicalisers, one of which is not RFC 8785

NTI's canonical JSON is sorted keys, `(',', ':')`, UTF-8, `ensure_ascii=False` — and Python's
number formatting. RFC 8785 is that **plus** the ECMAScript number rule: `2.0` is written `2`,
`1e21` is written `1e+21`, and so on. For documents of integers and strings the two agree byte for
byte. For a document containing a non-integer number they do not, and the signature then covers
different bytes on each side.

Measured, with a real RFC 8785 implementation (`pip install jcs`) rather than my reading of the
RFC:

```console
$ .venv/bin/python reports/participant-evaluations/creduent/jcs_boundary.py --jcs-python /tmp/jcsenv/bin/python
document       NTI canonical      JCS canonical      equal  signature verified under
integral       7b226167656e745f   7b226167656e745f   True   NTI=True JCS=True
one float      7b226167656e745f   7b226167656e745f   False  NTI=False JCS=True
```

The "integral" document has `agent_id`, `public_key`, `capabilities`, timestamps. The "one float"
document is the same with `"protocol_version": 2.0`. Everything else is identical; the only
difference is that JCS writes `2` where Python writes `2.0`.

And NTI's own neutral matrix caught it, which is the useful part — the divergence was not a
hypothesis, it was a failing vector in a suite this project already shipped. This block is the
recorded output from before the fix, kept as it was recorded; the same command against today's
code prints what is shown further down.

```text
demo-jcs-ed25519  [ed25519]                  # the name at the time
  vector                              expect      python-stdlib   round-trip
  creduent-integral                   accept      accept          accept
  creduent-one-float                  accept      reject          reject

mismatch: 2
  demo-jcs-ed25519/creduent-one-float: python-stdlib said reject, expected accept (signature does not verify over the canonical payload)
```

**What changed, and what it cost.** Three things, all of them in the direction this report asked
for:

1. NTI now implements RFC 8785, as its own module (`nti_conformance.jcs`), and the
   `jcs` package on PyPI is used as the oracle in `interop/jcs-vectors/`. The Python and
   TypeScript implementations are held to the same vectors, so the number rule is checked rather
   than asserted.
2. The format was renamed to what it is. `demo-jcs-ed25519` is now `demo-sorted-json-ed25519`,
   the old name still verifies and says in its reasons that it was renamed, and a new format
   `demo-rfc8785-ed25519` verifies bytes canonicalised by RFC 8785. The suite now ships vectors in
   both directions, including one signed over RFC 8785 bytes and presented to the sorted-json
   verifier, which rejects it for exactly the right reason.
3. Your vectors now declare `demo-rfc8785-ed25519` and pass. Reproduce it by pointing the matrix
   at the two vectors in `vectors/`:

```console
$ PYTHONPATH=packages/nti-neutral .venv/bin/python -m nti_neutral \
      --vectors reports/participant-evaluations/creduent/vectors
verdict: gaps  vectors: 2  formats: 1

demo-rfc8785-ed25519  [ed25519]
  vector                              expect      python-stdlib
  creduent-integral                   accept      accept
  creduent-one-float                  accept      accept

gap: 1
  demo-rfc8785-ed25519: one verifier and no second opinion
```

The `gap` line is the matrix being honest rather than satisfied: this format has one verifier, so
agreement between verifiers is not available. The second opinion is the `jcs` package itself,
which `packages/nti-conformance/tests/test_jcs.py` runs against the same vectors on every test
run.

**Which side is wrong is not mine to decide**, and there are two honest answers:

- If `creduent.json` admits non-integer numbers, NTI's canonicaliser is not RFC 8785 and must
  either implement the ECMAScript number rule or stop calling itself JCS. The adapter's name
  (`demo-jcs-ed25519`) and the module comment ("floats are refused rather than guessed at")
  already admit the second: it is a sorted-keys envelope with a JCS-shaped name.
- If `creduent.json`'s schema admits only integers and strings, the two are compatible today and
  the constraint should be stated in both documents, because it is load-bearing and invisible.

I have not been able to determine which, because I did not fetch the JSON Schema. That is the
first question in the reply.

## 2. What else NTI can and cannot take from Creduent

| Creduent element | What NTI can do with it | What it cannot |
| --- | --- | --- |
| `creduent.json` signed Ed25519 over JCS | Carry it as an evidenced artefact, bound by digest; `nti-neutral` already has a two-verifier adapter for exactly this envelope shape | Verify it with `nti-conformance`, which implements ML-DSA only (`../vaid/README.md` measures that boundary) |
| `public_key` declared inside the document | Nothing: NTI's receipt authority objects name a key id, not a self-declared key | Establish that the key belongs to the agent. That is exactly what Creduent's DNS binding is for |
| `_creduent.{domain}` TXT record | Nothing | Resolve DNS. NTI's verifier is offline by design |
| Registry attestation level | Could be carried as `observed_status.reason_code` + `source_id` in a receipt | Check it. NTI records what a gate said it read |
| Revocation (`level: revoked`, `410 Gone`) | Carry the statement, bound by digest | Guarantee freshness: `nti-conformance` allows a status read up to 300 s old, and does not compare the status with the decision (`../emilia/`) |
| `agent_id` = `creduent://example.com/mybot` | Use as `action.actor` verbatim | Interpret it. NTI treats principal identifiers as opaque strings |

The complementary direction is the interesting one: Creduent answers "who is this agent" and NTI
answers "what did it do, and is the record intact". A receipt whose `actor` is a `creduent://` URI
and whose authority object commits to the digest of a `creduent.json` is a defensible pairing,
and needs no change to either format *provided* the canonicalisation question is settled.

## 3. Proposed step, if both sides want it

1. **Settle the number rule** (section 1). One line in each specification, one vector.
2. **Add the two vectors here to `interop/neutral-vectors/`** — `creduent-integral` and
   `creduent-one-float` are already in the format that suite consumes, with `expect` and `why`.
   The second is deliberately expected to fail today: a failing vector that documents a real
   incompatibility is worth more than a passing one that hides it.
3. **Reciprocal test**: run Creduent's verifier over `vectors/creduent-integral.json` and
   `vectors/creduent-one-float.json` and report accept/reject per file. If their verifier accepts
   the float document, the divergence is confirmed from both sides; if it rejects both, their
   schema forbids floats and item 1 is documentation only.
4. **Do not** propose that NTI carries DNS or registry state. The pairing works because each side
   does one thing; a receipt that claims registry freshness it did not check is worse than no
   receipt.

## 4. Files

| Path | What it is |
| --- | --- |
| `jcs_boundary.py` | builds both documents, signs over JCS bytes, compares canonical forms, runs the neutral matrix |
| `vectors/creduent-integral.json`, `vectors/creduent-one-float.json` | neutral-matrix vectors, ready to add to `interop/neutral-vectors/` |
| `jcs-boundary.json` | the digests, signatures and per-form verification results |
| `RESPONSE.md` | the reply, ready to send |
