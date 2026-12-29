# Adoption playbook

How NTI moves from "an engineer read the README" to "two organisations use it in a real workflow and
neither of them is the author". This is an operating document, not a forecast. It defines what each
stage requires, what evidence closes it, what a failure looks like, and what may not be claimed
before it is closed.

**The one sentence this playbook exists to enforce:** early technical adoption is a function of
integration friction, not awareness. A hundred people who have heard of NTI and cannot install it
are worth less than one engineer who finished the [first integration kit](first-integration-kit.md)
and found it worked.

**Current position, stated honestly:** Stage 1 is happening (people read the repository and ask
technical questions). Stage 2 has been demonstrated by the maintainer and reported twice by third
parties, never observed. Stages 3–7 are not reached by anyone, including the author. No number in
this document is an adoption result; where a metric is unmeasured, it says so.

---

## 1. The stages

Each stage has an entry criterion (what must already be true), required technical evidence (what
must exist and be checkable by someone else), completion criteria, failure conditions, and a
"do not claim" line.

### Stage 1 — Discovery

An engineer understands the problem NTI addresses and can name a workflow in their own system where
portable execution evidence would help.

| | |
| :--- | :--- |
| **Entry criteria** | the README, [kit](first-integration-kit.md) and [integration guide](integration-and-evaluation.md) are public and internally consistent |
| **Required technical evidence** | the engineer can restate NTI's boundary unprompted (integrity ≠ authorisation ≠ truth), and name one concrete action in their system that produces an effect another party must accept |
| **Completion criteria** | a written description of that workflow, in an issue or a message, that a maintainer could not have written: their system, their counterparty, their current practice |
| **Failure conditions** | the engineer describes NTI as "AI security", "MCP logging", "a payment protocol", or asks what it replaces; the documentation, not the engineer, caused that |
| **Do not claim** | that anyone is interested. Discovery produces a workflow description or nothing |

### Stage 2 — Independent evaluation

The engineer reproduces the demonstration on their own machine without help from the author.

| | |
| :--- | :--- |
| **Entry criteria** | Stage 1 workflow described; [kit](first-integration-kit.md) §A is executable from a clean machine |
| **Required technical evidence** | a transcript or a written result: commands run, versions, expected versus actual verdicts, including at least one `FAIL` and one `INCONCLUSIVE` reproduced on purpose |
| **Completion criteria** | the engineer reports either "it worked as documented" or a specific failure with the receipt, command and expected verdict. Both close the stage; only silence does not |
| **Failure conditions** | installation needs the author, a dependency is missing from the lock, a documented command does not exist, a test count is wrong, a skipped test is described as passing |
| **Do not claim** | that an evaluation happened because a repository was read, or that a reproduction is an endorsement |

### Stage 3 — First installation

The engineer integrates NTI into a small, existing application workflow — their code, their tool
call, their effect digest, their signer.

| | |
| :--- | :--- |
| **Entry criteria** | Stage 2 closed; the engineer has a key, a place to build a receipt, and one action to represent |
| **Required technical evidence** | a receipt produced by their application for their own action, verified by someone other than the producer, with the verdict and the layer reasons stored |
| **Completion criteria** | one action in a real workflow produces a verifiable receipt, and the receiver's verdict is reproducible by a second run |
| **Failure conditions** | the receipt is built for a demonstration action; the effect digest cannot be recomputed by the receiver; the producer's verification is accepted as the receiver's; the integration exists only in a branch that was never run |
| **Do not claim** | that an installation is a deployment. One action is not a workflow |

### Stage 4 — Independent verification

A separate receiver — a different team, a different organisation, a different process with its own
keys — verifies the evidence using its own trust configuration.

| | |
| :--- | :--- |
| **Entry criteria** | Stage 3 receipt exists; the receiver's trust store is written by the receiver |
| **Required technical evidence** | the receiver's own policy document (accepted issuers, required evidence, replay policy, expected effect), the verdict it produced, and at least one refusal it produced for a bad input |
| **Completion criteria** | the receiver reaches `PASS` for good evidence and a specific `FAIL`/`INCONCLUSIVE` for bad evidence, without consulting the producer about the verdict |
| **Failure conditions** | the receiver copies the producer's trust store or expected effect; the producer explains the verdict; the receiver has no policy of its own |
| **Do not claim** | that independent verification exists because two directories exist on one machine. [Kit §B](first-integration-kit.md#b-producer-to-receiver-workflow-two-trust-boundaries) is the minimum bar |

### Stage 5 — Repeated use

The workflow runs repeatedly, and its operational behaviour is written down: what happens on a
retry, what happens when a key rotates, how long evidence is kept, who reads a `FAIL` at 03:00.

| | |
| :--- | :--- |
| **Entry criteria** | Stage 4 closed; the workflow is the one the organisation actually runs |
| **Required technical evidence** | a run log over time (count of receipts produced, verdicts, refusals caught), the retention rule for keys and evidence, the replay policy in force, and one documented incident where automation refused something |
| **Completion criteria** | the workflow has run enough times that the operator has an opinion about it — including at least one refused delivery or one caught substitution that manual process would have missed, or a documented finding that it caught nothing |
| **Failure conditions** | every run passes and nobody can say what a failure would look like; retention of retired keys is undefined; the replay state is deleted on deploy |
| **Do not claim** | that repeated use is adoption. It may be one team's experiment |

### Stage 6 — Organisational adoption

An organisation voluntarily uses NTI in a real workflow, with verifiable evidence and permission to
document it.

| | |
| :--- | :--- |
| **Entry criteria** | Stage 5 closed inside that organisation; the workflow predates NTI and would continue without it |
| **Required technical evidence** | a publicly verifiable artefact (repository, published receipt set, deployment document, report) that a third party can reach without asking anyone; the organisation's written confirmation of the entry text |
| **Completion criteria** | the entry exists in [ADOPTERS.md](../ADOPTERS.md) under "actual organisational adopters", with the link, the date, and the boundary of what is claimed |
| **Failure conditions** | the usage is a demonstration or a fork; the "adopter" is an individual contributor; the entry was written by the maintainer without written permission; the entry claims more than the artefact shows |
| **Do not claim** | adoption from an evaluation, a reproduction, a registration, a conference conversation, or a signed letter of intent |

### Stage 7 — Ecosystem expansion

A second independent organisation, or an independent implementation, reuses the integration
experience rather than starting from the README.

| | |
| :--- | :--- |
| **Entry criteria** | Stage 6 reached by at least one organisation, or an independent implementation that passes the published vectors |
| **Required technical evidence** | a second organisation's integration built from the first one's published notes (or an independent implementation's verdict table over the published vectors), plus the defects that experience surfaced |
| **Completion criteria** | the second party reaches Stage 4 without direct help from the author, and the defects they found are recorded and either fixed or documented |
| **Failure conditions** | the second integration is by the same author; the second implementation is a port of the first one's code; the "experience" is a README written after the fact |
| **Do not claim** | an ecosystem from two integrations by two people who already knew each other |

---

## 2. Metrics

Measure these; do not estimate them. Each one has a definition, a way to measure it, and the current
value. "Unmeasured" is an honest entry; a plausible number is not.

| Metric | Definition | How to measure | Current |
| :--- | :--- | :--- | :--- |
| Time to first successful installation | wall-clock from clone to first `PASS` verdict by a person who had not done it before | the evaluator writes the start and end times in the issue | unmeasured by a third party; the maintainer's run is ~4 minutes on a warm network |
| Time to first integration | wall-clock from a chosen workflow to a receipt verified by the receiver | evaluator's log | unmeasured; not attempted by a third party |
| Independently reproduced demonstrations | number of parties who ran [kit §A](first-integration-kit.md#a-first-installation-path) and reported the result | one entry per public report | two participant-reported reruns (2026-12-23, 2026-12-25), neither observed by the maintainer |
| Independent implementations | implementations of the receipt format not written by the author | code + verdict table over the published vectors | zero; `nti-verify-ts` is by the author |
| Actual organisational integrations | Stage 6 entries with a public artefact | [ADOPTERS.md](../ADOPTERS.md) | zero |
| Repeated workflow execution | count of runs in a workflow that predates NTI | the operator's own counters | zero reported |
| Unresolved interoperability issues | open issues where two implementations disagree, or a vector is ambiguous | issue tracker, labelled | see the issue tracker; the published vector suites are green in this repository, which is not the same number |

Two anti-metrics, listed so they are not used by accident: repository stars and the number of people
who say the project is interesting. They measure attention, and attention is not what is missing.

---

## 3. Reducing friction is the work

The first four stages are decided by friction, and friction is measurable. Each item below is a
friction source this repository had, and what was done about it:

| Friction | Effect on an evaluator | Status |
| :--- | :--- | :--- |
| the README described an enterprise security product | the wrong engineer arrived, with the wrong question | rewritten around the execution-evidence problem and its boundary |
| no single install-and-integrate path | each evaluator invented their own first step | [first integration kit](first-integration-kit.md) |
| stale absolute paths in the quickstart (`/workspace/nti`) | copy-paste failure on the first command | corrected to repository-relative commands |
| an unpinned dependency graph | "works on my machine" decisions mid-evaluation | one hashed lock file for the conformance path |
| a published wheel behind the source | an evaluator installs an old wheel and a flag in the documentation does not exist | closed on 2026-12-29 by publishing `0.6.1` from a tag; the release record carries the digests |
| verification described without showing refusals | evaluators could not see what NTI catches | every suite asserts expected `PASS`/`FAIL`/`INCONCLUSIVE` per case, and the kit walks through four refusals |
| no way to report a difference | an evaluator's finding died in a private thread | issue template with artefact, commands, expected verdict, environment |

The next friction items, in the order they block real evaluators:

1. `nti-conformance` on PyPI is behind the source. Either publish `0.6.1` or make the source
   install the documented default everywhere. Until then every external evaluation pays a tax.
2. `tests/three-domain-interop` needs state generated by the organisation demo. A fresh clone fails
   two tests. This is a test defect, recorded, not yet fixed.
3. `nti-verify` is not on npm, so the TypeScript verifier requires a build step.
4. There is no integration package (`pip install`-able) for the "wrap a decision" route; users copy
   from the examples.

---

## 4. What early infrastructure companies did, and what transfers

Four historical examples are relevant, and only in a narrow way. They are not a formula, they are
not a growth plan, and none of them is about the machine economy.

**Zip2 (1995–1999)** sold city-guide software and content to newspapers. The product improved by
direct engagement with businesses that had a specific, unglamorous need, and the early work was
hand-built per customer. *Transfer:* the first NTI user has a specific evidence problem with a named
counterparty, not a general interest in agent trust. Build for that workflow, by hand if necessary.

**Stripe (2010–2011)** grew by making the first installation trivial — a short snippet, no merchant
account, no waiting — and by the founders personally installing the product for early developers.
*Transfer:* the maintainer should be able to sit beside a first integrator, but the integrator must
be able to succeed when they cannot. The [kit](first-integration-kit.md) exists so the second
condition holds; §E of the kit describes the optional help.

**Facebook (2004)** launched inside one university before expanding campus by campus. A dense,
homogeneous initial community produced the feedback that made the next launch easier. *Transfer:*
one workflow in one organisation, with a real counterparty on the other side, teaches more than
fifty conversations. Do not widen the audience until one integration is finished.

**PayPal (1999–2000)** grew through an existing marketplace: sellers needed a payment method for
transactions that were already happening, and PayPal adapted to that workflow rather than asking the
marketplace to change. *Transfer:* find the evidence exchange that is already happening — the
screenshots, the exported logs, the reconciliation spreadsheet — and make that exchange verifiable.
Do not ask an organisation to adopt a new process so NTI has somewhere to sit.

None of these companies is a model for NTI's market, pricing or governance. They are used here for
one observation: adoption came from a specific workflow, made easy, supported by the people who
built it.

---

## 5. Seven principles for NTI's first user

1. **Find engineers with an existing cross-organisational evidence problem.** A team that already
   exports logs to a counterparty, already argues about what was delivered, or already keeps
   screenshots for an auditor. If nothing is exchanged today, NTI has nothing to replace.
2. **Do not pitch the whole machine economy to the first user.** One action, one counterparty, one
   verdict. The three-domain story is for the second conversation.
3. **Demonstrate one specific workflow.** "Your agent delivered 2400 units; here is the receipt from
   your producer and the refusal from your receiver when the number changes."
4. **Reduce installation friction before adding features.** Every documented command must work on a
   clean machine. Every skip in a test suite must say what it needed.
5. **Help the first engineers troubleshoot, in public where possible.** A question answered in an
   issue is worth more than the same answer sent privately, because the second integrator reads it.
6. **Measure actual use, not expressions of interest.** Verdicts produced, refusals caught, runs
   repeated. Not replies, not enthusiasm, not "we should talk".
7. **Use verified integration evidence to make the next introduction easier.** A second organisation
   is easier to reach with a first organisation's published notes than with a pitch.

---

## 6. Operating cadence (small, and deliberately boring)

- **Weekly:** triage issues; for every reported verdict difference, reproduce it and record the
  outcome; update the friction table in §3.
- **Per external evaluation:** record what was run, by whom, with which versions, and whether the
  maintainer observed it. Never upgrade "reported" to "verified" in the record.
- **Before any adoption claim:** re-read §1 Stage 6 and check the three conditions in
  [the evaluation guide §8](technical-evaluation-guide.md#8-evidence-required-before-claiming-an-adopter).
- **When a stage regresses** (for example a documented command stops working), record it as a
  regression in the friction table rather than editing the claim quietly.

The only success condition worth tracking for the next month: an engineer who is not the author
completes the first integration kit, reports what happened, and names a workflow. Everything else in
this playbook follows from that or does not happen.
