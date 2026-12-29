# Receiver configuration and trust assumptions

The verifier does not discover trust. The receiver supplies it. This file names
every input that decides a verdict, who is expected to sign it, and what happens
when it is absent.

## WIMSE v3 baseline (W1–W5)

| Input | File in this package | Trust assumption |
| :--- | :--- | :--- |
| Receipt key | `WIMSE-V3-EX-01.pub` | The receiver pinned this key out of band as the producer's key. |
| Accepted log policy | `trust-store.json` | The receiver chose which log ids and checkpoint keys it accepts. A log name is not accepted because it is a name. |
| Anchor state | `state-empty.json`, `state-duplicate.json`, `state-conflict.json` | The receiver supplies observations from outside the receipt. It is evidence of what the receiver saw, not a claim by the issuer. |
| Mode | `high-assurance` | A missing anchor is INCONCLUSIVE, not a pass. `local` would allow an offline receipt. |

The receipt key and checkpoint key are separate on purpose. A producer that
could reuse its receipt key as the checkpoint key could mint its own log. The
trust store pins the checkpoint key independently.

Required external inputs for a real decision:

- the producer's receipt public key;
- the deployment's accepted-log policy;
- current anchor state, including checkpoints and redemptions;
- the mode the deployment applies.

## Authorization v7 cases (A0–A9)

| Input | File in this package | Trust assumption |
| :--- | :--- | :--- |
| Producer key | `receipt.pub` plus `--signer-key-id` | The receiver knows which producer key should have signed. Without `--signer-key-id`, the receipt's own key id is only the signer's claim. |
| Accepted signers | `keyring.json` | The receiver configured the authorizer and delegation keys. The key id is checked against the key material. |
| Receiver policy | `policy.json` | The receiver holds the policy document the receipt names by digest. It decides the evaluation instant, delegation depth, revocation-evidence requirement and unknown-scope handling. |
| Admission | `admission.json` | The receiver decides which authorizers it admits and which dimensions it requires. |
| Current authority state | `authority-state*.json` or `--authority-state-url URL` | The statement must be signed by the authority, bound to the grant, and current for the question. A statement that leaves the grant live at the instant must carry `next_update` at or after that instant. A fetched statement is checked exactly like a file; the HTTP response is transport, not evidence. |
| Evaluation instant | derived from policy | `authority-at-execution` uses `observed_status.recorded_at`; `authority-at-acceptance` requires an acceptance record; `authority-at-instant` requires `--evaluate-at`. |
| Append-only publication (optional) | `publication.json` plus `publication.pub` and `--authority-publication-log-id` | The receiver pins the publication key and log id. The record must carry a signed checkpoint, a complete entry list and a previous checkpoint that is a prefix. This establishes a contained revocation; it does not establish absence. |

Required external inputs for a real decision:

- the producer public key and expected key id;
- the receiver's keyring, policy and admission document;
- a current, signed authority-state statement for the grant, supplied as a file or fetched over HTTP(S);
- an evaluation instant, either from the receiver policy or supplied explicitly.

## The four interpretations, mapped to inputs

| Interpretation | Input that decides it | Shipped result |
| :--- | :--- | :--- |
| Outside revocation evidence is REFUSE | A current statement that records revocation, bound to the grant, **and the receiver's own application of it** | A1, A4, A8: INCONCLUSIVE/2 without that record; `interop/revocation-application/` shows the FAIL/1 it produces with one |
| No current-state evidence is NOT EVALUABLE | No authority-state statement, an unverified one, or only a historical statement with no `next_update` | A2, A6, A7, A9: INCONCLUSIVE/2 |
| Authentic bytes alone never silent PASS | No keyring, policy, admission or authority state | A9: INCONCLUSIVE/2, JSON `authorized execution: not_established`; the human-readable output adds the `NOT-AN-AUTHORIZATION-CLAIM` note |
| Evidence restored from before a revocation | The receiver holds only the grant's historical no-revocation statement | A2, A7: INCONCLUSIVE/2 |

## What the receiver does not assume

- It does not assume a receipt key is a trust anchor.
- It does not assume the issuer's status block is independent evidence of
  revocation.
- It does not assume an old signed statement is current just because it is
  signed. A statement that leaves the grant live needs a `next_update` at or
  after the evaluation instant; absent is not a freshness claim.
- It does not assume a log name means an accepted log.
- It does not assume a publication response is append-only because it is signed
  or because it has a timestamp. It verifies a checkpoint and a previous
  checkpoint prefix, and it still does not treat a snapshot as proof of absence.
- It does not assume the producer's scope covers an action; it reads the grant
  and the delegation chain.
- It does not assume a missing document is a forgery. A missing document is
  INCONCLUSIVE; a signature that verifies under the wrong key or a scope that
  excludes the action is FAIL.

The last two points are the receiver-side distinction this package is testing.
They are not the same verdict, and the package keeps them separate.
