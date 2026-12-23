# Receipts for Temporal activity attempts

A Temporal workflow history is the most authoritative record most companies have of what their
software actually did: every activity, every retry, every failure, in order. It is also unsigned and
lives inside a namespace, so a reader outside that namespace has nothing to check.

This interceptor mints one receipt per activity attempt, inside the customer's own worker:

- the identity of the attempt: namespace, workflow id, run id, activity type, attempt number;
- a digest of the activity input and of what it returned, or of the error it raised;
- a signature over all of it, verifiable offline against a pinned key.

Nothing about Temporal changes. No workflow file changes, no new field, no version bump, no request
to the vendor. The customer's worker already has permission to see its own executions; that is the
permission the receipt needs.

## Use it

```python
from pathlib import Path
from temporalio.worker import Worker

from interceptor import ReceiptInterceptor, jsonl_sink
from nti_receipt import ReceiptMinter

minter = ReceiptMinter(key, jsonl_sink(Path("receipts/worker.jsonl")))
worker = Worker(client, task_queue="refunds", workflows=[RefundFlow],
                activities=[charge_card], interceptors=[ReceiptInterceptor(minter)])
```

One added argument. `temporalio` is imported only by `interceptor.py`, and only if it is installed, so
the receipt format does not depend on the SDK.

## What a failure receipt is for

A retried activity produces one receipt per attempt, and a failed attempt produces a receipt too,
before the exception leaves the interceptor. That is the case companies actually argue about: a refund
that failed three times, a charge that succeeded on the fourth. A log line says "attempt 3 failed".
A receipt says attempt 3 failed, with this input, at this time, signed by the worker, and it cannot be
relabelled afterwards without breaking the signature.

The error string is hashed rather than stored. The receipt says that a failure happened and pins
which failure through the digest, without writing a customer's error text into a signed log. Keep the
worker's own error record beside it; the digest is what ties the two together.

## Try it

```console
python -m unittest -v test_receipt
```

The tests run the real receipt path — identity, digest, signature, sink — with a real coroutine at the
execution boundary. What they do not do is run a Temporal server; that boundary is the one stand-in,
and it is Temporal's, not ours.

## What this does not prove

- **Not that the activity's side effects happened.** A receipt says the worker observed a result. If
  the activity wrote to a database and the write was rolled back, the receipt still says success.
- **Not that Temporal's own history matches.** The receipt is the worker's testimony, signed by the
  worker's key. Comparing it to the server's history is a separate check, and a useful one.
- **Not protection against a dishonest operator.** Whoever holds the signing key can mint receipts for
  executions that never happened. The receipt moves trust from "believe our dashboard" to "check this
  signature against this pinned key" — it does not remove trust from the key holder.
- **Not a standard, and not an endorsement by Temporal.** This is a client-side example. Temporal has
  not reviewed it, and no one at Temporal has agreed to anything by it existing.
