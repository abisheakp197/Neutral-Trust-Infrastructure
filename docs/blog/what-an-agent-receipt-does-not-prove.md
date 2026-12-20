# What an agent receipt does not prove

This is the post that decides whether an auditor takes the rest of the project seriously.
It is a list of things a receipt cannot do, written by the people who built it, because a
vendor who only tells you what their artefact proves is telling you they have not thought
about the boundary.

If you are evaluating NTI, read this first. If it is not enough for your use case, the
project is not the right fit and you should know that before you spend a week integrating.

## The short version

A receipt proves representational integrity and observed decision/arrival binding. It does
not prove the action was authorized, it is not legal compliance, and it says nothing about
whether a third party is trustworthy.

Everything below is a consequence of that sentence.

## It does not prove authorization

The receipt contains a `decision` field. `Allow` means the gate allowed the call. It does
not mean allowing it was correct, lawful, or within someone's authority.

Authorization is a decision made by a policy engine, a human approver, or a mandate. The
receipt records that the decision happened and binds it to what was observed. If the policy
was wrong, the receipt is a faithful record of a wrong decision.

Anyone who tells you a signature proves authorization is selling you a category error.
The signature proves the record was not altered, not that it was right.

## It does not prove the action was good

An agent can call a tool, get a 200, and cause harm. The receipt will say `Allow`, with a
response digest, and both of those statements will be true. Representational integrity is
about the record matching reality, not about reality being acceptable.

## It is not compliance

No receipt, bundle, verdict or exit code in this repository constitutes legal advice, a
compliance determination, or certification by anybody. There is no mapping from "receipt
verifies" to "we are compliant with X", and we do not publish one.

Auditors may find signed evidence easier to work with than screenshots. That is a
practical improvement in their working conditions, not a legal conclusion.

## It is not a trust anchor

NTI does not run a certificate authority, a registry of approved parties, or a reputation
service. A receipt does not make anyone trustworthy. It gives a verifier something to
check against a key they pinned themselves.

If you need to know whether an organisation is who they say they are, that is identity
infrastructure, and it is a different problem with different failure modes.

## It does not prove independence when the signer is the actor

The verifier prints this, and it is the most important line in the output:

```text
PASS: nti.wimse.interop/2 decision=Allow
  integrity: PASS
  authority: PASS
  signer org:nti-demo (same operator as actor)
```

When the signer and the actor are the same operator, you have proof that the operator's
record has not changed since they wrote it. You do not have proof that an independent
party saw anything. If your threat model includes the operator, you need a second party:
a counterparty signature, or a transparency service that returns an inclusion proof. The
`nti.wimse.interop/3` profile has anchor and clearing verdicts for that arrangement.

## It does not prove the payload was benign

`payload_hash` binds the request bytes. `response_digest` binds the response bytes. Neither
tells you what those bytes mean. A receipt for a prompt-injection payload that succeeded
looks exactly like a receipt for a legitimate call.

## It does not survive a compromised signing key

If the private key leaks, an attacker can produce receipts that verify. The `signing_key_id`
is inside the signed root, so you can tell which key made a claim and revoke it, but you
cannot retroactively distinguish good receipts from forged ones made with the same key
before the revocation. Key custody is the weakest link and no format fixes it.

## It does not replace your logs

A receipt is a small document about one action. It does not contain the prompt, the model
output, the tool's full response, or the stack trace. Keep your traces. The receipt is what
you hand to someone who cannot have your traces.

## It does not prove the tool behaved correctly

A receipt binds the decision to the arrival. If the MCP server returned wrong data, the
receipt records that wrong data faithfully, by digest. Verifying the receipt tells you the
response has not changed since it was observed. It does not tell you the response was
correct.

## What is left, and why it is worth having

After all of that, the claim is narrow and it holds: a specific action was recorded with a
specific decision, a specific result was observed, and a third party can check both
without trusting the operator's infrastructure.

For a dispute, that is the difference between an assertion and evidence. For an auditor,
it is a file they can run a command against.

Narrow claims are the ones that survive a hostile reviewer.

Verifier:
[`nti-conformance`](https://pypi.org/project/nti-conformance/). Format:
[`docs/spec`](../spec).

A receipt proves representational integrity and observed decision/arrival binding. It
does not prove the action was authorized, it is not legal compliance, and it says
nothing about whether a third party is trustworthy.
