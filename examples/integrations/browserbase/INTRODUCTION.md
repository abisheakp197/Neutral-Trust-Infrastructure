# Introduction: three different infrastructure concerns

Browser-agent systems produce evidence that is easy to confuse and hard to use
later. This integration exists to keep three questions apart.

## 1. Browser execution: what happened in the browser?

Browserbase is browser execution infrastructure. Its public API describes
sessions (id, status, timestamps, project, region, `userMetadata`) and exposes
session logs: CDP events such as console logs, network activity and page
lifecycle events. That is execution observability: useful to debug a run and to
see what a browser did.

But execution evidence from a provider is not the same thing as a portable
receipt a third party can rely on. A log record says what the provider's service
observed or returned. It does not, by itself:

* bind the run to a named agent operating under a named operator;
* show that the agent was authorised, by whom, for which exact task and until
  when;
* travel to a different party that does not trust the producer's database;
* tell the receiver whether the evidence it received is complete or was edited;
* record a receiver's own decision to accept, hold or refuse.

A provider log can also be incomplete or shaped by the provider's tooling. A
digest of such a log still proves only byte integrity, not origin. In this
repository, **no Browserbase evidence exists**: the example is synthetic and
says so in every item. The point is the infrastructure boundary, not invented
Browserbase output.

## 2. Agent identity and delegated authority: who allowed this?

A signature proves that a key signed bytes. It does not prove that anyone was
allowed to do the thing. NTI keeps these claims in separate signed documents:

* **identity** — the actor (`agent:browser-runner@org:...`) and the operator
  (`org:...`) the receipt is signed for;
* **delegation** (`nti.delegation/2`) — what the planner is willing to have
  done, by which delegate, under which contract and operation, on which exact
  effect, with an expiry;
* **authorisation** (`agentic_datacenter.action_authorization/1`) — a named
  approver's signature for this exact principal, contract, arguments and time
  window, once.

The receipt references the delegation (`action.capability_token_ref`), names the
capability/contract (`action.capability_id`), commits to the exact effect
(`action.payload_hash`), and is signed by the executing agent's key. The
receiver does not take the expected effect from the receipt: it holds its own
expectation, checks the delegation independently, and checks the approver's
signature.

That is why "expired authority", "revoked authority", "delegation mismatch" and
"identity mismatch" are different failures. They fail at different layers, for
different reasons, and the receiver reports which one.

## 3. Portable independent verification: can someone else check it?

A producer's own verdict is worth little to a receiver. The receiver here:

* receives an exported bundle (receipt, evidence, delegation, approval);
* uses its **own** trust store, expected identity, expected effect and replay
  memory;
* runs the **independent** `nti-conformance` verifier in a separate process
  (a second implementation the signer did not write);
* adds receiver layers for identity, evidence presence/integrity, receiver
  policy and revocation;
* returns `PASS`, `FAIL` or `INCONCLUSIVE`, and a reliance decision
  (`ACCEPT_EVIDENCE_ONLY`, `HOLD`, `REFUSE`).

Two rules make this meaningful:

1. **Missing evidence never becomes `PASS`.** If the bundle has no browser
   evidence, the receipt may still be intact, but the evidence layer is
   `INCONCLUSIVE` and the receiver `HOLD`s.
2. **Cryptographic integrity is not provenance.** The receipt signature and
   Merkle root prove the signed bytes are intact. The evidence digest proves the
   supplied evidence is the content the signer committed to. Neither proves that
   Browserbase produced the evidence, that a real browser ran, or that the page
   content is true. The receiver prints this limitation in every report.

## Why this is not "signing synthetic browser logs"

Signing a synthetic log alone proves only that a local key signed a local file.
This example instead demonstrates the full chain:

* evidence, provenance, content integrity, identity, delegation, receipt,
  verification and reliance are separate, inspectable parts;
* the adapter reuses the established NTI receipt builder and post-quantum
  signing path rather than inventing a format;
* the receiver catches a modified evidence bundle even after the attacker
  recalculates the declared content digest and rebuilds the transport envelope;
* the receiver catches a valid receipt executed by the wrong identity, bound to
  the wrong delegation, verified after expiry, or withdrawn by receiver policy;
* the report states which facts are synthetic, which are producer-asserted, and
  which were independently verified.

## What comes when Browserbase access exists

[`browserbase_contract.py`](browserbase_contract.py) defines the seam: required
inputs, expected session metadata, acquisition boundary, provenance
requirements, error handling, unsupported capabilities and field mapping to NTI.
The live HTTP/SDK adapter is deliberately not implemented. It can be completed
and validated only with real credentials and official API responses. Until then,
`UnavailableBrowserbaseAdapter` refuses every live call and points to the
synthetic producer.
