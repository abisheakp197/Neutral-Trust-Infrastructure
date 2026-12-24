# Request to the Firecrawl engineering team

This is a request for information and, if it is useful, for a test — not a
request for access, credentials or customer data. Nothing below needs anything
confidential, and a synthetic example is fine wherever a real trace cannot be
shared.

Context: NTI is a receipt format for recording what an automated call returned
and letting a third party check that record later. We have a synthetic bundle in
this directory that verifies with one command (`VERIFICATION.md`). What it cannot
tell us is whether the shape matches a workflow you actually run.

## The five things

**1. One representative, sanitized execution example.**
A single scrape or crawl call — request and response — with anything sensitive
removed or replaced. URL, status, the returned content, and any identifier your
API returns for that call are enough. If a real trace cannot leave your systems,
an invented one that has the same *shape* is equally useful to us; please mark it
as invented so we do not mistake it for production data.

**2. What evidence you would want a third party to be able to verify.**
For the workflow in (1): what would an outside party need to be able to check?
For example — that a given response was the one returned, that it was returned at
a particular time, that a crawl covered the URLs it claimed, that a failure was
reported rather than silently dropped. We would rather hear which of these is
real and which is not than guess.

**3. Any audit or logging mechanism that already covers this.**
If your existing logs, request ids, or crawl manifests already let a customer
prove "this is what your API returned to me at 14:02", then the gap may be small
or nonexistent, and we would like to know that before anyone spends time on an
integration. What do those records contain, who can read them, and what can a
customer check without your help?

**4. What additional independent verification would be useful.**
Specifically: is there a check a *customer* or a *third party* could run, on
evidence they hold, that your current records do not already support? If the
answer is "none, our logs are sufficient", that is a useful answer and we will
record it.

**5. Whether you can run the verifier against the resulting evidence.**
`pip install nti-conformance==0.5.1`, then one command per receipt. It is offline
and takes about a minute (`VERIFICATION.md` has the exact commands and the
expected output, including the failure cases). If someone can run it against an
example from (1), we would like to know what verdict it returns and whether the
verdict was the one you expected. A `FAIL` or an `INCONCLUSIVE` on a real example
is more informative to us than a `PASS` on our own fixture.

## What we are not asking for

* No API keys, tokens, credentials, or access to any environment.
* No customer data, PII, or customer-identifying URLs. Redact or substitute.
* No production secrets, internal hostnames, or non-public architecture detail.
* No commitment to adopt, integrate, pilot, or publish anything.
* No meeting. Written answers to the five points are enough to decide whether
  this is worth more of your time.

## What we will do with the answers

* If (3) shows your existing records already cover the workflow, we will say so
  in the write-up rather than propose an integration.
* If (2) names a property the current receipt format does not express — for
  example completeness over a crawl, which this package does not prove — we will
  record it as a gap rather than pretend the sample covers it.
* Anything you send is used only to check whether the receipt shape fits a real
  workflow. If an example is marked invented, we will describe it as invented.

## Where to look first

* `VERIFICATION.md` — the three-minute path, with the real output of every
  command, including the tampered cases.
* `LIMITATIONS.md` — what a receipt does not establish, including the parts where
  the answer is "not implemented".
* `WORKFLOW.md` — the caller-signed shape in this package versus the
  provider-signed shape it does not contain.
