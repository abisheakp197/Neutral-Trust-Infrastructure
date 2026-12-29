# nti-verify (TypeScript)

Verify NTI execution receipts from a JavaScript stack, with no Python sidecar.

Same rules as the Python verifier, same exit codes, same verdicts. That claim is
tested rather than asserted: `test/parity.test.ts` runs both implementations over
every receipt vector this verifier implements -- revisions 1 to 3, the WIMSE v2 and
v3 vectors, the AMEP receipts and the `/4` fixtures -- and fails if they disagree.
The `/5` and `/6` authorization vectors are not in that set, because this verifier
does not implement those schemas; it returns `INCONCLUSIVE` for them and says so.
The parity test skips itself when no Python verifier is on `PATH`; set
`NTI_PYTHON_VERIFIER` to the interpreter and module, for example
`"python3 -m nti_conformance.cli"`, to run it.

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
| `verdict` | `PASS`, `FAIL` or `INCONCLUSIVE` for the receipt as a whole |
| `reasons` | why the answer is not a clean `PASS`: `NOT_EVALUABLE` (the evidence needed is absent or unbound) or `STALE` (it was read and does not describe the instant); a `FAIL` can carry `NOT_EVALUABLE` when a layer above the refusing one never ran |
| `authority_evaluated` | whether the authority questions were put at all |
| `exit` | `0` PASS, `1` FAIL, `2` INCONCLUSIVE |

A layer that was never reached reports `NOT EVALUATED` rather than `PASS`: an
integrity failure means the status questions were never asked of this document.
That is a layer state, never the overall `verdict`, which stays one of three
values; `reasons` carries `NOT_EVALUABLE` there so a gate can tell "I could not
ask" from "I asked and cannot tell".

A definite contradiction in the authority material still fails, so a receipt that
says two incompatible things is refused even when its bytes also fail. A receipt
that carries no status block asks this layer nothing at all, so `authority` stays
`NOT APPLICABLE` there: `authority_applicable` is `false`, nothing was skipped,
and `PASS` would claim an answer to a question the receipt never put. It ranks
with `PASS` in the overall verdict.

The status block inside a receipt is the issuer's account of what a registry
said. Pass the registry's own signed answer to be checked against it instead:

```ts
const report = verify(receiptText, publicKey, {
  statusResponse: JSON.parse(readFileSync("status-response.json", "utf8")),
  statusKey: registryPublicKey,
  statusSource: "registry:example-lab:authority",
  // requireStatusResponse: true,  // no signed answer means INCONCLUSIVE, not PASS
});
```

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

## Selective disclosure

A receipt that stores a hash of the arguments can only be checked against
arguments an auditor already holds. `ntiproxy` receipts (version 3 and later)
therefore also carry a Merkle root over the argument fields, and a holder of the
original arguments can reveal one field without revealing the rest:

```ts
import { verifyDisclosure } from "nti-verify";

const result = verifyDisclosure(bundle, receipt.args_merkle_root);
if (!result.ok) throw new Error(result.problems.join("; "));
// result.fields === ["ticket_id"]
```

The bundle is verified against the root the receipt signed, so a field that
rebuilds that root was in that call. The test fixture is generated by the Python
producer, which makes this a parity test as well: if the two implementations
disagreed about leaf encoding or tree shape, it would fail on the first vector.

## Command line

```bash
node src/cli.ts receipt.json --key issuer.pub
node src/cli.ts receipt.json --key issuer.pub --json
```

For `/7` authorization evidence, `--authority-state file` may be repeated, and
`--authority-state-url URL` fetches a statement at verification time. The fetched
object is checked by the same signature and binding rules as a file; the HTTP
response is not evidence by itself. A failed fetch is an evidence gap, not a
usage error.

`--require-append-only-revocation` requires a publication record instead of a
current endpoint statement. Supply `--authority-publication`, a pinned
`--authority-publication-key`, and `--authority-publication-log-id`; the URL form
and `--authority-publication-timeout` / `--authority-publication-max-bytes` also
exist. A verified record that contains a bound later revocation is INCONCLUSIVE,
like one that does not: the record orders the withdrawal against the checkpoint,
not against this receiver, and only the receiver's own signed
`nti.revocation.application/1` record (`--revocation-application`,
`--revocation-application-key`) can say when it applied the withdrawal. A record
with no bound later revocation is INCONCLUSIVE too: one snapshot does not prove
absence. The record shape and vectors are in
`interop/authority-publication-vectors/`.

`src/cli.ts` is the `bin` entry, so an installed copy answers to `nti-verify`.
The `--json` report carries `authorization_status`, `authorization_comparison` and
`authorization_comparison_basis` beside `claims`, matching the Python verifier. A skipped
comparison is explicit: it is not an authorization claim.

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

Implemented as well: verification of selective-disclosure bundles produced by
`deploy/nti-proxy`, and of the cross-signed key-transition statements in
`packages/nti-neutral` (through that package, which owns the format).

Not implemented: the issuer quorum and OTel paths of the Python tool, and policy
signing. Those are Python-only today, and receipts that need them are reported as
out of scope rather than passed.

## Licence

Apache-2.0.
