# Receipt algorithms

**Status:** implemented in `integrations/agentic-datacenter/nti_algorithms.py`
**Applies to:** receipt schemas `nti.receipt.pq/4` (current), `/3` and `/2`.
The signature rules here are the same in all three; only the envelope differs.

## The split

A receipt has two parts that change at different rates.

- **Envelope** — `schema`, `recorded_at`, `correlation_id`, `merkle_domain`,
  `leaves`, `merkle_root`, `decision`, `diagnostics`, `anchor`. Fixed by this
  specification.
- **Signature** — `{"alg", "key_id", "value"}`. The algorithm is a name in the
  envelope, not an assumption in the code.

The commitment is over the decision, not the signer: the same inputs produce the
same `merkle_root` whichever algorithm signs them. A deployment therefore
chooses its algorithm without forking the format.

What is signed is the canonical body: UTF-8 JSON, sorted keys, no whitespace,
`signature` removed. `anchor` is inside the signed body, so a timestamp token
and a signature cannot be swapped independently.

## Registry

| Name | OID | Family | Public key | Signature | Status |
|---|---|---|---|---|---|
| `ML-DSA-87` | 2.16.840.1.101.3.4.3.19 | post-quantum | 2592 B | 4627 B | implemented |
| `ML-DSA-65` | 2.16.840.1.101.3.4.3.18 | post-quantum | 1952 B | 3309 B | registered |
| `Ed25519` | 1.3.101.112 | classical | 32 B | 64 B | implemented |
| `SM2-SM3` | 1.2.156.10197.1.301 | national | 64 B | 64 B | registered |
| `ES256` | 1.2.840.10045.4.3.2 | classical | 64 B | 64 B | registered |

`registered` means the format defines the name and a receipt carrying it is
refused with a reason. It never means "checked partially". The distinction
matters to a reader: an unknown name means the receipt is not ours, a registered
name means our build is behind.

Aliases resolve to one canonical name. `Dilithium5` and `ML-DSA-87` are the same
algorithm, because the Rust core answers to both; `sm2` is `SM2-SM3`.

## Rules a verifier must follow

1. Read the algorithm from `signature.alg`. Never assume one.
2. Refuse an unknown name.
3. Refuse a registered name this build cannot check.
4. Refuse when the supplied verifier implements a different algorithm than the
   receipt names.
5. Check `signature.key_id` equals `sha256:` + SHA-256 of the public key bytes.
6. Verify the signature over the canonical body. Any failure is a failure.

## Adding SM2-SM3

The name, OID and sizes are already in the registry, so a Chinese deployment can
emit receipts today and a verifier that gains SM2 support will accept them
unchanged. What is missing is verification.

- Verification follows GB/T 32918.2: `ZA = SM3(ENTL ‖ ID ‖ a ‖ b ‖ xG ‖ yG ‖ xA ‖ yA)`,
  `e = SM3(ZA ‖ M)`, then the standard point check with the SM2 curve parameters.
- The signer identity value `ID` is part of the input. GB/T 32918.2 defaults it to
  `1234567812345678`, and that default is the only profile this specification
  currently defines. A deployment using a different value needs a field to say
  so before its receipts are portable; that field does not exist yet.
- Add a verifier behind `nti_algorithms.verifier("SM2-SM3", key)`, flip `status`
  to `implemented`, and add conformance vectors. Until all three are done, the
  name stays `registered`.

The same steps apply to `ML-DSA-65` and `ES256`.

## Why this exists

A standards body cannot mandate a foreign algorithm. A format that hardcodes one
signature scheme can be referenced by one jurisdiction's rules and no other's.
Separating the envelope from the algorithm is what lets the same receipt schema
be named in a European harmonised standard, a Chinese national standard and a US
procurement clause without three incompatible variants.
