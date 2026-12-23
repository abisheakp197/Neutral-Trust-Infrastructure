#!/usr/bin/env python3
"""The Temporal side: observe an activity attempt and mint a receipt for it.

Two layers, so that nothing here rots when the SDK changes:

* `observe()` is plain asyncio. It runs a callable, mints a receipt for the
  success or for the failure, and re-raises whatever the activity raised.
* `ReceiptInterceptor` is the Temporal wrapper. It exists only if `temporalio`
  is installed; the worker imports it, the receipt format does not.

Usage in a worker, unchanged except for one line:

    from temporalio.worker import Worker
    from interceptor import ReceiptInterceptor, jsonl_sink
    from nti_receipt import ReceiptMinter

    minter = ReceiptMinter(key, jsonl_sink(Path("receipts.jsonl")))
    worker = Worker(client, task_queue="q", workflows=[...], activities=[...],
                    interceptors=[ReceiptInterceptor(minter)])

The interceptor sits in the customer's own worker, so the permission to observe
these executions is the customer's, and the vendor is not asked for anything.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Awaitable, Callable

from nti_receipt import ReceiptMinter


@dataclass(frozen=True)
class ExecutionIdentity:
    """What the worker can see about one attempt, with no Temporal import."""

    namespace: str
    workflow_id: str
    run_id: str
    activity_type: str
    attempt: int


async def observe(minter: ReceiptMinter, identity: ExecutionIdentity,
                  activity_input: Any, call: Callable[[], Awaitable[Any]]) -> Any:
    """Run `call`, mint a receipt for what happened, and re-raise on failure.

    A failure mints a receipt before the exception leaves, because an attempt
    that failed is evidence: the reader sees the input, the attempt number and
    the error, and can check that all three were recorded at the time.
    """
    try:
        result = await call()
    except BaseException as exc:
        minter.failed(
            namespace=identity.namespace, workflow_id=identity.workflow_id,
            run_id=identity.run_id, activity_type=identity.activity_type,
            attempt=identity.attempt, activity_input=activity_input,
            error=f"{type(exc).__name__}: {exc}")
        raise
    minter.executed(
        namespace=identity.namespace, workflow_id=identity.workflow_id,
        run_id=identity.run_id, activity_type=identity.activity_type,
        attempt=identity.attempt, activity_input=activity_input)
    return result


def jsonl_sink(path: Path) -> Callable[[dict], None]:
    """Append one receipt per line. Append-only by convention, not by enforcement."""

    def write(receipt: dict) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(receipt, sort_keys=True) + "\n")

    return write


def _identity_from_activity_info(info) -> ExecutionIdentity:
    return ExecutionIdentity(
        namespace=getattr(info, "namespace", "default"),
        workflow_id=info.workflow_id,
        run_id=info.workflow_run_id,
        activity_type=info.activity_type,
        attempt=info.attempt,
    )


try:  # the wrapper exists only where the SDK does
    from temporalio.worker import Interceptor
    from temporalio.worker._interceptor import ActivityInboundInterceptor, ExecuteActivityInput

    class _ReceiptActivityInbound(ActivityInboundInterceptor):
        def __init__(self, next: ActivityInboundInterceptor, minter: ReceiptMinter) -> None:
            super().__init__(next)
            self._minter = minter

        async def execute_activity(self, input: ExecuteActivityInput) -> Any:
            from temporalio import activity

            identity = _identity_from_activity_info(activity.info())
            return await observe(self._minter, identity, input.args,
                                 lambda: super(_ReceiptActivityInbound, self)
                                 .execute_activity(input))

    class ReceiptInterceptor(Interceptor):
        """Mints a receipt for every activity attempt this worker executes."""

        def __init__(self, minter: ReceiptMinter) -> None:
            self._minter = minter

        def intercept_activity(self, next: ActivityInboundInterceptor) -> ActivityInboundInterceptor:
            return _ReceiptActivityInbound(next, self._minter)

except ImportError:  # no SDK: the receipt layer still works and still tests
    ReceiptInterceptor = None  # type: ignore[assignment]
