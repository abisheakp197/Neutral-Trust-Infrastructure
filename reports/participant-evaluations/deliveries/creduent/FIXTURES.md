# Fixtures

| File | What it is |
| :--- | :--- |
| `../../creduent/vectors/creduent-integral.json` | A `creduent.json`-shaped document with no non-integer number, signed over RFC 8785 bytes, declared as `demo-rfc8785-ed25519` |
| `../../creduent/vectors/creduent-one-float.json` | The same document with `"protocol_version": 2.0` — the case that separates the two canonicalisers |
| `../../creduent/jcs-boundary.json` | The stored comparison from `jcs_boundary.py`: canonical bytes, equality, and which canonical form each signature verifies under |
| `../../creduent/jcs_boundary.py` | The generator, and the only code needed to reproduce §1 of `EXPECTED_RESULTS.md` |
| `../../creduent/jcs_crosscheck.py` | Compares NTI JCS, the `jcs` oracle and `rfc8785` on the shared 15-case set |
| `packages/nti-neutral` | The neutral matrix that runs the vectors against a verifier (repository path) |

Both vectors are written to the shape Creduent's `SPEC.md` describes, read at commit `7cf0f13`.
**No Creduent SDK was used and no Creduent-signed document is included.** The key is deterministic
(seed `0x22` repeated), so the vectors can be regenerated.

```console
$ cd reports/participant-evaluations/deliveries/creduent
$ sha256sum -c MANIFEST.sha256
```

## Verification state

| Check | Result |
| :--- | :--- |
| Signature verifies over RFC 8785 bytes | yes, both vectors |
| Signature verifies over NTI sorted-keys bytes | yes for `integral`, no for `one float` — and that is the finding, not a defect |
| Neutral matrix verdict | `gaps: 1`, no mismatches |
| Independent second implementation | **canonicaliser:** `rfc8785` agrees on all 15 shared cases. **receipt verifier:** none — that is the gap line |
