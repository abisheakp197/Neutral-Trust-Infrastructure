# ube-foundation — the NTI core runtime

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE.md)

The core runtime of Neutral Trust Infrastructure (NTI): a local, in-process decision engine for
autonomous agents, with a capability model, caveats, ML-DSA-87 (FIPS 204) signatures, a hash-chained
audit log, and a threshold vote collector. It answers one question at a time: *may this actor perform
this operation, here, now?*

It is a reference implementation, not a certified or production-ready product. A local `Allow` is a
policy answer; it is not evidence another organisation can verify. That is the receipt layer, in
`../packages/nti-three-domain` and `../integrations/agentic-datacenter`.

- **Install (Python, wheels for Linux/macOS/Windows, Python 3.10+):** `pip install "ube-foundation>=0.5.0"`
- **Quickstart:** [../QUICKSTART.md](../QUICKSTART.md)
- **What the runtime does and does not establish:** [../WHITEPAPER.md](../WHITEPAPER.md)
- **End-to-end: receipt, bundle, independent verification:** [../docs/first-integration-kit.md](../docs/first-integration-kit.md)

Use `>=0.5.0`: the 0.4.x line signs a pre-standard Dilithium variant that no FIPS 204 implementation
accepts. The Rust crate also carries a Kyber1024 KEM which the crate labels as FIPS 203 ML-KEM-1024.

## License

Apache License 2.0. See [LICENSE.md](LICENSE.md) or [../LICENSE](../LICENSE).
