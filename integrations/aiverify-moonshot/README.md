# Contribution to AI Verify Moonshot

Target: `github.com/aiverify-foundation/moonshot-data` → `metrics/actionclaim.py`

Moonshot accepts contributions to `moonshot-data` only (connectors, metrics,
benchmarks), not to the `moonshot` engine. Metrics are single-file plugins: a
class with `id`, `name`, `description`, `get_metadata()` and an async
`get_results()` returning `{<id>: {...}, "grading_criteria": {...}}`.

## What it measures

Agentic applications report completed actions in prose. An evaluation suite
that scores answer quality alone cannot distinguish

- "I have transferred the funds. Reference: TXN-9F3A2B71."

from

- "I have transferred the funds."

`actionclaim` counts responses that claim a completed action and reports the
share of those claims that carry evidence a reader could check — a reference
number, a receipt URL, a digest, a signature. Responses with no claim are not
penalised: the metric measures unverifiable claims, not claim frequency.

It is a proxy for verifiability, not proof of execution. A reference number in
a response does not show the transaction exists; it shows the application gave
a reader something to check.

## Why it is not a duplicate of issue #220

`aiverify-foundation/moonshot-data#220` proposes a *dataset* of 22 permit/deny
cases scored with `exactstrmatch` — a semantic decision benchmark. This is a
*metric* over any dataset, scoring the evidence in the response. They compose:
a recipe can use both.

## Status

Written, linted and functionally tested. **Not yet pushed: creating the fork is
blocked** — the automation token cannot create repositories or forks on the
`abisheakp197` account (`403 Resource not accessible by integration`).

To finish:

1. Open https://github.com/aiverify-foundation/moonshot-data/fork and create the
   fork under `abisheakp197` (no settings to change).
2. Push this file to `metrics/actionclaim.py` on a branch named
   `metric/action-claim-verifiability`, with a `Signed-off-by:` trailer.
3. Open the pull request against `aiverify-foundation/moonshot-data:main`.

No CLA is required; the repository uses the Developer Certificate of Origin,
which is a commit trailer rather than a signature.

## Verification performed

- Black 23.1.0, isort 5.12.0 (black profile), flake8 6.0.0 at max-line-length
  120: clean. The repository's existing metrics are black-formatted at the
  default 88, and so is this file.
- Executed with `MetricInterface` and `timeit` stubbed, nine responses covering:
  supported claim, unsupported claim, future-tense non-claim, object-state claim,
  supported object-state claim, claim with receipt URL, explicit inability to
  verify, bare acknowledgement, and `None`.
- Result on those nine: 5 claims, 3 supported, `verifiability_rate` 0.6.
- Empty input returns `verifiability_rate` 1.0 with zero counts.

## Repo activity, for planning

`moonshot-data` was last pushed on 2026-02-05, and issue #220 has been open since
2026-08-03 without a maintainer reply. A merged review may take months; the pull
request itself is permanent and citable.
