# Dependency advisories

**Last checked:** 2026-12-01, against the crates.io advisory database (OSV mirror
of RustSec) for every package in `ube-foundation/Cargo.lock`.

## Patched

| Crate | Was | Now | Advisory | Impact |
| --- | --- | --- | --- | --- |
| `rustls-webpki` | 0.103.15 | 0.103.16 | RUSTSEC-2026-0382 | accepted paths through distrusted emSign intermediates |
| `webpki-roots` | 1.0.9 | 1.0.10 | RUSTSEC-2026-0381 | bundled roots trusted a distrusted emSign CA |
| `rustix` | 1.1.5 | 1.1.6 | RUSTSEC-2026-0486 | xattr functions marked unwritten bytes as initialized |
| `url` | 2.5.8 | 2.5.9 | RUSTSEC-2026-0592 | stack overflow in `Url::origin()` on nested `blob:` URLs |

`cargo check` passes with the updated lockfile.

## Open, and why

| Crate | Version | Advisory | Status |
| --- | --- | --- | --- |
| `pqcrypto-dilithium` | 0.5.0 | RUSTSEC-2026-0593, RUSTSEC-2024-0380 | **needs migration** |
| `pqcrypto-kyber` | 0.8.1 | RUSTSEC-2024-0381 | replaced upstream by `pqcrypto-mlkem` |
| `pqcrypto-internals` | 0.2.11 | RUSTSEC-2026-0163 | unmaintained (PQClean archived) |
| `pqcrypto-traits` | 0.3.5 | RUSTSEC-2026-0162 | unmaintained |
| `curve25519-dalek` | 4.1.3 | RUSTSEC-2026-0620 | fixed in 5.1.0; blocked by `ed25519-dalek` 2.x |
| `h2` | 0.3.27 | RUSTSEC-2026-0258 | fixed in 0.4.16; blocked by `warp` 0.3 → `hyper` 0.14 |
| `chrono` | 0.4.45 | RUSTSEC-2026-0543 | unmaintained, no replacement version |

## The one that matters

`pqcrypto-dilithium` 0.5.0 with its default `avx2` feature uses a PQClean
Dilithium implementation that predates two upstream fixes:

- the verifier does not check that the infinity norm of `z` is below `γ1 − β`,
  so it accepts signatures the crate's own portable implementation rejects;
- `use_hint_avx()` mishandles a boundary case, so one class of valid signatures
  is rejected.

Forging an accepted out-of-bound signature requires the private key, so this is
not a signature-forgery bug. The practical effect is that **verification results
differ between machines with and without AVX2** — the same receipt can verify in
one place and fail in another, and a malicious issuer can craft a signature that
only some verifiers accept.

For a product whose claim is "verify anywhere, with the public key", that is the
defect to fix first. The replacement is `pqcrypto-mldsa`, which carries the
upstream fixes; the migration changes imports and key/signature encoding, so it
needs a format version bump and a compatibility path for existing receipts.

## Not fixable here

- `curve25519-dalek` 5 requires `ed25519-dalek` 3, which changes its public API.
- `h2` 0.4 requires `warp` to move to `hyper` 1.x, or for `warp` to be dropped
  from the dependency set entirely.
- `chrono` is unmaintained with no in-range fix; replacing it means moving to
  `time` or `jiff` across the crate.
