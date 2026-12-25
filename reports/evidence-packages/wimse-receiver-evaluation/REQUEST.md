# Request

This package was prepared from the task brief supplied on 2026-12-24 for Larry,
Steven and the WIMSE chairs. No separate message from Larry or Steven is stored
in this repository, so this file records the request as it was given, not a
paraphrase of an email that is not present.

## What was requested

A reproducible, independently checkable receiver package containing:

1. Producer evidence and exact input bytes for every test case.
2. The expected receiver verdict for every case.
3. The verifier version, exact base commit and working-tree state, and
   reproducible execution instructions.
4. Receiver trust configuration: the trust assumptions and the inputs the
   receiver must supply.
5. SHA-256 checksums for every package file.
6. A case-by-case table with expected verdict, actual verdict and explanation.

The package is an evaluation artefact. It is not an adoption, endorsement,
certification, or standards-approval proposal.

## Steven's four scenarios

1. Replay of a genuine bundle after authorization state changes.
2. A delegation validly signed but expired or revoked at receipt time.
3. Evidence restored from before a revocation.
4. Producer identity verifies, but the producer's scope does not cover the
   requested action.

## Steven's receiver interpretations

- Outside revocation evidence: **REFUSE**.
- No current-state evidence or holder unreachable: **NOT EVALUABLE**.
- Authentic bytes alone must never produce a silent **PASS**.

## What was not requested

- A new protocol revision.
- A new verifier behaviour.
- A claim that WIMSE v3 carries authorization evidence it does not carry.
- A claim that NTI has been independently validated by a third party.
- An email to Larry, Steven, the WIMSE chairs, or anyone else. None was sent.

## How this package answers the request

`EXPECTED_RESULTS.md` gives the case table. `FIXTURES.md` gives the exact bytes
and hashes. `TRUST.md` gives the receiver configuration and input ownership.
`RUN.md` gives the commands. `LIMITATIONS.md` records the residual single-fetch
freshness limit after the A2/A7 correction and the live-lookup addition.
