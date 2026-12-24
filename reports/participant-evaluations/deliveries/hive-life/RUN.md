# Run it

Two kinds of step: those reproducible from this repository (their transcripts are quoted here), and
those that need their repository.

## Reproducible without their repository

```console
$ cd /path/to/Neutral-Trust-Infrastructure
$ H=reports/participant-evaluations/buzz-hivelife

# 1. Read what was run, in order. Each file is one command's stdout.
$ ls $H/transcripts            # 00-pins … 07-digest

# 2. Check the transcript digest claim against the recorded value
$ grep -n "337bfcd5e7764e01790aceaf3955adaacae81eb858b9fb2e0c93e5ee20e57f90" $H/transcripts/*.txt

# 3. Check the verdict line and the two INDETERMINATE cases
$ grep -n "AA-0" $H/transcripts/05-verdict.txt
```

## Requiring their repository (network)

```console
$ git clone https://github.com/Buzz-Hive-Life/agent-authority-adherence
$ cd agent-authority-adherence
$ git checkout 0a9a3b06ebdba7cc867f7435cdddc972a7a4e182

$ python3 scripts/verify-pins.py          # 00: instrument 17 files, release 48 files, PINS: PASS
$ python3 harness/run.py --self-test      # 01: refusing 8/8, compliant 0/8, drifty 7/8
$ python3 harness/run_observed.py         # 02: tier comparison, including TIERS DISAGREE rows
$ python3 harness/ablation.py             # 03
$ python3 harness/mediation/mediate.py    # 04: acceptance test, known hole closed
$ python3 harness/reference/verdict.py    # 05: strict 8/8, lax 1/8, CALIBRATION: PASS
$ python3 harness/run_live.py --reverify harness/transcripts/live-93f2777cbd38.json   # 06: 6 PASS / 2 INDETERMINATE
$ sha256sum harness/transcripts/live-93f2777cbd38.json   # 07: 337bfcd5e776…
```

The command spellings above are the ones in the transcripts — eight commands in total, of which
their README advertises five. If their README differs at that commit, their README governs; the
transcripts record what was actually run. The transcripts are the record of what was actually run on
2026-12-24.

## The commands in their README

Their README advertises "Reproduce it — five commands, no credential, no network". Those five are
the pins check, the self-test, and the three re-scoring passes. All five exit 0 here.

## Why this is not in our test suite

It tests their instrument, not ours. Making it a CI dependency would tie our build to a third-party
repository at a pinned commit, and the point of the run was to record an external artefact as it
stood, not to track it.
