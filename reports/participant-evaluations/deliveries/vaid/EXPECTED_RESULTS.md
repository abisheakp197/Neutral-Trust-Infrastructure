# Expected results

Produced 2026-12-24 on this repository's working tree, with Python 3.13.15 and Node v24.22.3.
Both verifiers were run: `nti-conformance` 0.6.0 (Python) and `nti-verify` 0.1.0 (TypeScript).

## Step 1 — the three measurements

```
receipt signature alg  Ed25519
public key (32 bytes)  d04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9778737

nti_receipt.verify (library, Ed25519)                    PASS
  signature key id                                       vaid:sha256:10ba682c8ad13513971e8b56881aab8bd702bb807796eca81932c735a94d6e6d
nti-conformance --receipt (Ed25519 public key): FAIL: nti.receipt.pq/4 decision=Allow (exit 1)
  integrity: FAIL
  FAIL algorithm Ed25519 is not admitted by nti.receipt.pq/4: that rule set admits ML-DSA-87, ML-DSA-65, ML-DSA-44. A classical signature over a document that names a post-quantum rule set is a different claim, not a weaker pass: use the classical profile if that is what the producer signs
nti-conformance --receipt (classical profile): PASS: nti.receipt.ed25519/1 decision=Allow (exit 0)
  integrity: PASS
  authority: PASS
nti-conformance --alg Ed25519 (raw signature): PASS Ed25519 signature verifies (exit 0)
```

## What each line establishes

| Line | Establishes | Does not establish |
| :--- | :--- | :--- |
| `nti_receipt.verify` PASS | the library can verify an Ed25519 signature over this canonical body | that a receipt naming `pq/4` may carry it |
| `--receipt` on the mixed document, FAIL / exit 1 | the rule set is enforced by algorithm, and the refusal is a *contradiction*: the document claims `pq/4` and does not meet it | that Ed25519 is unsupported. It is supported, under its own profile |
| `--receipt` on `nti.receipt.ed25519/1`, PASS / exit 0 | a classical receipt verifies, with the authority dimension answered | that a classical receipt is post-quantum |
| `--alg Ed25519` PASS | the raw signature path works independently of receipts | anything about the receipt's contents |

The middle line is the one worth arguing about, and it used to say `INCONCLUSIVE` (exit 2) with
`--alg Ed25519` a usage error (exit 64). Both were corrected: a mixed document is now `FAIL`, and
the raw path accepts Ed25519. The correction is recorded rather than quietly applied.

## Step 2 — exit codes to check yourself

| Command | Verdict | Exit |
| :--- | :--- | :--- |
| `--receipt …/ed25519-receipt.json` | FAIL | 1 |
| `--receipt …/ed25519-receipt-classical-profile.json` | PASS | 0 |
| `--alg Ed25519 --message …canonical --signature …` | PASS | 0 |

## Step 3 — the same receipts through the TypeScript verifier

```
$ node packages/nti-verify-ts/dist/cli.js reports/participant-evaluations/vaid/vectors/ed25519-receipt.json --key reports/participant-evaluations/vaid/vectors/ed25519.pub
verdict: FAIL
  integrity: FAIL
  authority: PASS
  failure: algorithm Ed25519 is not admitted by nti.receipt.pq/4: that rule set admits ML-DSA-87, ML-DSA-65, ML-DSA-44. A classical signature over a document that names a post-quantum rule set is a different claim, not a weaker pass
  authorized execution: contradicted
  (exit 1)

$ node packages/nti-verify-ts/dist/cli.js reports/participant-evaluations/vaid/vectors/ed25519-receipt-classical-profile.json --key reports/participant-evaluations/vaid/vectors/ed25519.pub
verdict: PASS
  integrity: PASS
  authority: PASS
  authorized execution: not_established
  (exit 0)
```

The two implementations agree on both documents: the rule-set refusal is a property of the format,
not of the Python code. The `authorized execution` detail lines are elided above; the verdicts and
exit codes are the measured values.

## Step 4 — delegation boundaries, `nti.receipt.pq/7`

Four of NTI's own v7 vectors (`interop/authorization-v7-vectors/`), the same commands through both
verifiers:

```
01-established                              python=0  typescript=0
03-delegation-widens                        python=1  typescript=1
04-delegation-chain-broken                  python=1  typescript=1
24-link-key-belongs-to-another-principal    python=1  typescript=1
```

The three failures say why, and the messages are the substance of the boundary:

| Case | Message both verifiers print |
| :--- | :--- |
| `03-delegation-widens` | `delegation[0]: the child grants ['transfers:write'], which the parent does not grant` |
| `04-delegation-chain-broken` | `delegation[0] is issued by 'org:other:ops' and the link above it delegated to 'org:example:ops': the chain is not continuous` |
| `24-link-key-belongs-to-another-principal` | `delegation[0] is issued by 'org:example:ops' and signed under 'sha256:34f9…654a', which this receiver's keyring registers to 'org:example:elsewhere': the key does not belong to the principal the link names` |

**What this establishes:** NTI enforces attenuation, chain continuity and key-to-principal binding
on its own scope algebra, in both implementations.

**What it does not establish:** anything about VAID's delegation algebra. The scopes here are NTI's
(`capability`, `amount_max`, and policy-named constraints). No VAID chain was produced or run.

## What you should send back

The one measurement that would move this forward is your own verifier over
`ed25519-receipt-classical-profile.json` and over the attestation's canonical bytes. If your
verifier accepts the first, the binding-by-digest option has no obstacle on your side. If it
rejects the second, the canonicalisation differs and everything above is moot until that is fixed.
