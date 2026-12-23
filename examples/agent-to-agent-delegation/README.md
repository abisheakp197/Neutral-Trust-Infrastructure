# Agent-to-agent delegation

Agent A delegates one operation to agent B. A person authorises that exact step.
B evaluates both, executes, and signs an NTI receipt. An independent verifier
checks that the receipt executes *that* delegation, under *that* authorisation.

Three documents, three signers, three checks:

| Document | Signed by | Algorithm | Answers |
|---|---|---|---|
| delegation (`nti.delegation/2`) | agent A | ML-DSA-87 | what may be done, by whom, until when, on what effect |
| authorisation (`agentic_datacenter.action_authorization/1`) | a named person | Ed25519 | this exact action, these exact arguments, once |
| receipt (`nti.receipt.pq/4`) | agent B | ML-DSA-87 | what B did, committed to by a Merkle root |

## The authorization gap, and what closes it

A receipt proves that a key signed bytes. It says nothing about permission.
Before this work, `nti-conformance` had no way to compare the effect a receipt
commits to against the effect somebody approved (issue #161), so a gate that
signed the wrong effect produced a receipt that passed everything.

Two changes close it, and neither alters the receipt format:

1. **`--expected-payload-hash`** on the verifier. A receipt that commits to a
   different effect than the one supplied is a definite `FAIL`, not an unknown.
2. **A presented authorisation**, checked by the rule already in this repository
   (`authorizations.find`, ADR 0049): principal, contract, exact arguments,
   window, single use. The verifier requires `action.payload_hash` to equal the
   digest of the authorised arguments.

With no authorisation presented, the authorization layer is `INCONCLUSIVE` and
the final verdict can never be `PASS`. That is the point: absent authority is an
unknown, not a pass.

## Run it

```console
python demo.py
```

Individual steps:

```console
python delegate.py --scenario all        # agent A writes delegations, the approver signs
python execute.py  --scenario all        # agent B evaluates, acts, signs
python verify_execution.py --bundle run/evidence/bound.bundle.json
python verify_execution.py --bundle run/evidence/bound.bundle.json --json
```

## Expected output

```
  bound                              PASS          expected PASS          ok
  without-authorization              INCONCLUSIVE  expected INCONCLUSIVE  ok
  authorization-for-another-action   INCONCLUSIVE  expected INCONCLUSIVE  ok
  expired                            INCONCLUSIVE  expected INCONCLUSIVE  ok
  wrong-delegate                     INCONCLUSIVE  expected INCONCLUSIVE  ok
  multistep                          PASS          expected PASS          ok
  chain-too-wide                     INCONCLUSIVE  expected INCONCLUSIVE  ok
  beyond-authority                   FAIL          expected FAIL          ok
  stale                              FAIL          expected FAIL          ok
  replayed                           PASS          expected PASS          ok
  replayed                           FAIL          expected FAIL          ok
  unsigned-delegation                INCONCLUSIVE  expected INCONCLUSIVE  ok
  tampered-delegation                FAIL          expected FAIL          ok
  forged-authorization               FAIL          expected FAIL          ok
```

## What each case shows

* **without-authorization** — B refuses to act, so there is no receipt. The
  verifier reports `INCONCLUSIVE`: absence of evidence is not evidence of failure.
* **authorization-for-another-action** — the person approved 10 units, the
  delegation asks for 2400. The authorisation names exact arguments, so it does
  not stretch.
* **beyond-authority** — a deliberately broken agent executes 9000 units under a
  2400 unit approval and signs anyway (`--simulate-noncompliant-agent`). The
  verifier fails it at four layers: integrity (expected effect), effect binding,
  authorisation, and delegation.
* **stale** — the same valid receipt, verified after the delegation expired.
* **unsigned-delegation** — A did not sign the delegation, so B refuses to act on
  it. An unsigned delegation is a permission anyone on the transport could write.
* **tampered-delegation** — A signed it, then a field was widened. The receipt is
  genuine, the authorisation is genuine, and the `delegation_signature` layer is
  the only thing standing between the widened scope and a PASS.
* **forged-authorization** — the receipt is genuine and the authorisation's
  signature was altered; only the authorisation layer fails.

## Simulated versus real

Real: ML-DSA-87 receipts, Ed25519 authorisations, Merkle roots, canonical JSON,
the trust store, the delegation rules, and the verification path.

Simulated: the three agents, the operation, and the approval workflow. The
approver's key is a file in `run/keys`, not a hardware token behind a person.

## Files

```
delegate.py            agent A and the approver
execute.py             agent B
verify_execution.py    the independent verifier
demo.py                all of it, with expected verdicts
common.py              keys, receipts, paths
run/                   generated state (gitignored)
```
