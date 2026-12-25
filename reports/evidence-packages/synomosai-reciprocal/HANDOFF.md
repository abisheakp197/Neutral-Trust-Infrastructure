# Reciprocal handoff for `uibc-core`

This is the NTI half of the exchange. The `uibc-core` half is yours.

## What to run against `uibc-core`

Use `fixtures/nti_receipt.json` as the base and each file in `variants/` as a
candidate receipt. For every file, record:

- whether `uibc-core` accepts or rejects the proof;
- the exit status and any diagnostic;
- whether the result depends on the order of `merkle_proof.siblings`.

The variants that matter most are:

| File | NTI result | Question for `uibc-core` |
| :--- | :--- | :--- |
| `variants/siblings-reversed.json` | FAIL/1 | Does a skip-anywhere reader accept the reversed order? |
| `variants/promoted-repeated.json` | PASS/0 | Is a repeated no-op promoted entry accepted? |
| `variants/promoted-value-forged.json` | FAIL/1 | Is a promoted value checked, or skipped without checking? |
| `variants/standard-proof.json` | PASS/0 | Is the promoted entry optional? |

Do not use this table as a prediction of your result. It is the NTI result. The
point of the exchange is to find where the two readers differ.

## What to send back

A small table with the same seven variant names, your verdict, and the version
or commit of `uibc-core` used. If `uibc-core` has its own fixture with a
different proof shape, include the fixture and its SHA-256; do not send only a
prose description.

## What this handoff does not claim

- It does not claim that `uibc-core` is wrong.
- It does not claim that NTI's proof rule is the only defensible one.
- It does not claim that either package is a specification change.
- It does not claim that any variant was run against `uibc-core` by NTI.

If you prefer, run the NTI verifier on your fixtures first and send the failures;
the same exchange works in either direction.
