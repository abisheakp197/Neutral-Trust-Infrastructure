# Guide for an organisation considering NTI

For an architect or engineering lead deciding whether NTI fits a workflow they
already have. It is deliberately about *their* workflow, not about the project.

## 1. Start from a workflow, not from NTI

Pick one of these, if you have one. If none applies, NTI probably does not earn its
keep yet.

| Your situation | The question NTI answers |
| :--- | :--- |
| You receive work, data or reports from another organisation and have to prove later what you received | what exactly did they send, and was it intact? |
| You act on someone else's authority (a grant, a delegation, a contract) and must show it was live at the time | does the claim stand at the instant I acted? |
| You run agents that hand tasks to each other, possibly across organisations | who authorised this step, and can the next party check it without calling you? |
| You deliver a service to a machine or an agent acting for another party, and settle against what happened | what was delivered, when, and can both sides verify the same record? |
| You are asked "prove you did not change this" in a dispute | does the evidence pre-exist the dispute, in a log both sides accept? |

What NTI does not do: it does not observe the world, it does not decide whether
you may act, and it does not encrypt anything.

## 2. What you provide, what you get

**You provide:** the event to evidence, a signing key (or a key service), and the
identities you want pinned.

**You get:** a signed receipt (JSON) at the boundary you chose, a verifier that
turns it into a report, and a decision record that says what your receiver did
about it.

| Step | Artifact | Command |
| :--- | :--- | :--- |
| produce | receipt | `python demo.py` in each `examples/*/` directory, or your own signer; see `docs/first-integration-kit.md` |
| verify | report | `nti-conformance --receipt r.json --public-key k.pub --json` |
| decide | `nti.receiver.decision/1` | `nti_conformance.reliance.decide` with your policy and trust store |
| attest | signed decision | `nti_conformance.reliance.attest` / `verify_attestation` |

## 3. The three boundaries you must keep separate

1. **The bytes.** Verified by whoever holds the receipt. Costs one command.
2. **The key.** A pin is a statement by the receiver about an identity. It is not
   something the producer can satisfy by assertion.
3. **The authority.** A scope in `nti.trust.issuers/1`: which issuer may speak for
   which actor and capability. Two receivers over the same evidence will differ
   here, and both can be right.

If a pilot collapses these three into "we trust them because they signed it", the
pilot is not testing NTI; it is testing a shared secret with extra steps.

## 4. Effort, in the order it arrives

| Week | Work | Blocking dependency |
| :--- | :--- | :--- |
| 1 | run the demonstrations; pick the event; pin a key | none |
| 2 | emit receipts in a test environment; verify them | signing key |
| 3 | write the receiver policy and trust store; decide on `issuer_account` vs source signature | a second party, or a simulated one |
| 4 | record decisions; agree retention and who answers a `HOLD` | organisational, not technical |

The technical work is small. The row that usually stalls is the second party: a
cross-organisational claim needs a second organisation to agree to it.

## 5. Failure modes to plan for

| Symptom | Meaning | What to do |
| :--- | :--- | :--- |
| `INCONCLUSIVE` + `STALE` on a routine basis | your status reads are older than the receiver's window | read status closer to the decision, or agree a window |
| `FAIL` on `integrity` in transit | something rewrote the file | stop; do not re-sign and resend as if nothing happened |
| `PASS` everywhere but nobody acts differently | you are verifying evidence you would have trusted anyway | the pilot is not exercising the boundary |
| `HOLD`s that nobody clears | no named owner | the policy requires one; name the person |
| every receipt held for the source signature | receiver policy stricter than the producer's capability | decide which side moves |

## 6. What to ask before you commit

- Which event, exactly, and who signs it?
- What does a receiver gain that it cannot get from a database row and a phone call?
- Who pins our key, and how do they learn it changed?
- Is `issuer_account` enough, or do you need the status source's signature?
- What is the retention period, and who may forward the receipt?
- What will you count as success — one workflow run, a hundred, a dispute avoided?

Once those are answered, `docs/first-integration-kit.md` is the shortest path to a
running integration, and `docs/technical-evaluation-guide.md` is the path to an
evaluation you can publish without asking us first.
