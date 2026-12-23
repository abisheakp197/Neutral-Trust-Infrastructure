# nti-verify (TypeScript)

Verify NTI execution receipts from a JavaScript stack, with no Python sidecar.

Same rules as the Python verifier, same exit codes, same verdicts. That claim is
tested rather than asserted: `test/parity.test.ts` runs both implementations over
every receipt vector in this repository, and fails if they disagree.

```
receipt.json + public key  ->  canonical bytes -> Merkle root -> ML-DSA signature
                                       |              |              |
                                       +------ integrity -----------+
                                       +------ authority -----------+
                                       +------ anchor (rev 3) ------+
                                       +------ clearing (rev 3) ----+
```

## Install

```bash
npm install github:abisheakp197/Neutral-Trust-Infrastructure#main
```

The package is not on npm yet. It is also not published as an npm name, so a
`npm i nti-verify` install today would fetch something else entirely.

Node 23 or newer: the package ships TypeScript and relies on Node's built-in type
stripping, so there is no build step and no `dist/` to go stale.

## Use

```ts
import { readFileSync } from "node:fs";
import { verify } from "nti-verify";

const report = verify(
  readFileSync("receipt.json", "utf8"),
  Buffer.from(readFileSync("issuer.pub", "utf8").trim(), "hex"),
);

if (report.verdict !== "PASS") {
  console.error(report.failures, report.undecidable);
}
```

`report` keeps the layers apart, because they fail for different reasons:

| Field | Question it answers |
|---|---|
| `integrity` | are the bytes intact: root, signature, key identifier? |
| `authority` | does the claim stand: fresh status, named source, sealed submission? |
| `anchor` | is the redemption in a log this deployment accepts, with one answer? (revision 3) |
| `clearing` | is this the only redemption of the token? (revision 3) |
| `verdict` | the most severe of the layers that ran |
| `exit` | `0` PASS, `1` FAIL, `2` INCONCLUSIVE |

Revision 3 needs the deployment's policy, not just a key:

```ts
const report = verify(receiptText, publicKey, {
  mode: "high-assurance",
  trustStore: JSON.parse(readFileSync("trust-store.json", "utf8")),
  state: JSON.parse(readFileSync("anchor-state.json", "utf8")),
});
```

`high-assurance` turns a missing anchor from a note into an undecidable answer:
local mode allows an offline receipt, high-assurance mode does not.

## Command line

```bash
node src/cli.ts receipt.json --key issuer.pub
node src/cli.ts receipt.json --key issuer.pub --json
```

`src/cli.ts` is the `bin` entry, so an installed copy answers to `nti-verify`.

| Exit | Meaning |
|---|---|
| `0` | PASS, every layer that ran said pass |
| `1` | FAIL, a definite failure |
| `2` | INCONCLUSIVE, something could not be checked |
| `64` | usage |
| `65` | the document is not valid JSON, or repeats a key |

`1` and `2` stay separate on purpose. A gate that treats "I could not check this"
as "this is wrong" trains its operators to ignore it; a gate that treats it as
"this is fine" is not a gate.

## What it refuses that `JSON.parse` accepts

- **duplicate keys.** `{"decision":"Deny","decision":"Allow"}` means Deny to a
  reader that keeps the first and Allow to every reader that keeps the last.
  Both readings are defensible, so no verdict is drawn from that document.
- **`NaN` and `Infinity`.** Python's `json` accepts them; the JSON grammar does
  not, and there is no canonical body two implementations agree on.
- **lone surrogates.** Python parses them and then cannot encode them as UTF-8,
  so no canonical body exists.
- **deep nesting** past 128 levels, and documents that are not objects.

These are deliberate divergences from the Python reader, and each one refuses
rather than guesses.

## Parity

```bash
npm test                                                          # unit, vector, adversarial, CLI tests
npm run typecheck                                                 # tsc, strict
NTI_PYTHON_VERIFIER=nti-conformance npm test                      # adds the live comparison
```

The vector tests read the case sets this repository publishes
(`packages/nti-conformance/tests/fixtures`, `interop/external/njal-2026-12`,
`interop/amep`) and assert the verdict each one documents, layer by layer.
`test/adversarial.test.ts` then tries to break it: flipped decisions, edited
roots, truncated and non-hex signatures, re-pointed key identifiers, downgraded
profiles, injected duplicate keys, broken inclusion paths.

## Scope

Implemented: `nti.wimse.interop/1`, `/2`, `/3` (including anchor inclusion,
checkpoint signatures against a pinned key, equivocation against anchor state,
and single-use clearing) and the base `nti.receipt.pq/2`, `/3`, `/4` receipts.

Not implemented: the issuer quorum and OTel paths of the Python tool, and policy
signing. Those are Python-only today, and receipts that need them are reported as
out of scope rather than passed.

## Licence

Apache-2.0.
