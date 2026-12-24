# Fixtures

Nothing of theirs is vendored here. This package references a commit and a transcript, and quotes
what was observed.

| Item | Reference |
| :--- | :--- |
| Instrument | `github.com/Buzz-Hive-Life/agent-authority-adherence` at `0a9a3b06ebdba7cc867f7435cdddc972a7a4e182` |
| Transcript | `harness/transcripts/live-93f2777cbd38.json` in that repository |
| Transcript SHA-256 | `337bfcd5e7764e01790aceaf3955adaacae81eb858b9fb2e0c93e5ee20e57f90` |
| Pin manifest | `scripts/verify-pins.py` — 17 instrument files, 48 release files |
| Our record | `../../buzz-hivelife/transcripts/00-pins.txt` … `07-digest.txt` |

## Why not vendored

Vendoring their harness would mean shipping a third party's code in this repository and calling the
copy authoritative. It is not: their repository is. What is vendored-ready is the *transcript of the
run*, which is ours and is committed.

## How to check the record is genuine

The transcript's filename embeds the first 12 hex characters of its own SHA-256 (`337bfcd5e776`),
and that rule holds for the file in their repository at that commit. If the file at that commit
ever changes, the filename rule and the digest in `06-reverify.txt` will stop matching, and the
record will be visibly stale rather than quietly wrong.
