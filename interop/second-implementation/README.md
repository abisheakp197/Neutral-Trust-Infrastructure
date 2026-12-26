# A second implementation of the receipt formats

Written from the specification in `docs/`, in JavaScript, so that "there are two
implementations" is something a reader can run rather than take on trust. It
shares no code with the Python packages and it is not a translation of them: the
canonicaliser, the Merkle tree and the verdict rules were written against the
specification, and where the two disagree the differential test fails.

## How it is tested

The differential tests live in the Python suite, because they compare this parser
against the Python one on the same bytes:

    cd ../.. && npm ci --prefix interop/second-implementation
    .venv/bin/python -m pytest tests/three-domain-interop/test_second_implementation.py -q

`npm run parity` from this directory runs the same command. There is no `npm test`: an empty test
script that exits 0 is worse than none, because a green run would mean "nothing ran".

## What it does

    node src/verify.mjs <receipt.json> --key <public-key-hex> [--json]
    node src/digest.mjs <document.json> [--body-only]

Exit codes are the ones the Python conformance tool uses: 0 PASS, 1 FAIL,
2 INCONCLUSIVE. `verify.mjs` checks the Merkle root of a `/4` or `/5` receipt
against the slots recomputed from the receipt, checks the signature over the
body with the signature removed, and refuses to call anything usable when it
cannot compute an algorithm or a structure.

## What it deliberately refuses

* Duplicate keys in the JSON. `JSON.parse` keeps the last one, so
  `{"decision":"Deny","decision":"Allow"}` reads as Allow to it and as Deny to a
  parser that keeps the first. This parser refuses both readings.
* Non-integer numbers. Python writes `1.0` where JavaScript writes `1`, and a
  canonicalisation that produces two byte strings for one document is not a
  canonicalisation. Both implementations refuse a fraction; this one says so in
  the verdict rather than silently rounding.
* A `/4` receipt carrying an `authority` block. A `/4` root has four leaves and
  none of them is the authority, so the block would travel unsigned.
* Any claim about an algorithm it cannot compute. Unknown is `INCONCLUSIVE`,
  never `PASS`.

## How it is tested

The differential tests live in the Python suite, because they compare this parser
against the Python one on the same bytes:

    cd ../.. && npm ci --prefix interop/second-implementation
    .venv/bin/python -m pytest tests/three-domain-interop/test_second_implementation.py -q

`npm run parity` from this directory runs the same command. There is no `npm test`: an empty test
script that exits 0 is worse than none, because a green run would mean "nothing ran".

## What it does not do

It does not check inclusion proofs against a log, does not verify a receiver's
policy layer (trust stores, replay, authorisation ledgers), and does not speak
the service protocol. It verifies one receipt against one public key, which is
the part where two independent readings can plausibly disagree.

## What the differential test found

`tests/three-domain-interop/test_second_implementation.py` builds receipts with
the Python code, asks both verifiers, and compares. Two findings are recorded
rather than smoothed over:

1. **Sorting.** Python sorts keys by code point; JavaScript's default sort
   compares UTF-16 code units, which orders `U+1F600` before `U+FFFD` where
   Python orders it after. Same document, two canonical forms, two different
   signatures. This implementation compares code points explicitly, and the
   test includes a document with both characters.
2. **Classification of a malformed receipt.** A receipt with no `merkle_root`
   is `FAIL` to the integration verifier (the document is malformed) and
   `INCONCLUSIVE` here (a check that cannot be run). Both refuse to pass it.
   The difference is in the vocabulary, not in the outcome, and the test asserts
   each side's documented answer so a future change to either is visible.

## Installing

    cd interop/second-implementation && npm install

The tests skip, with that command in the reason, when node or `node_modules` is
absent. A skip is not a satisfied requirement.
