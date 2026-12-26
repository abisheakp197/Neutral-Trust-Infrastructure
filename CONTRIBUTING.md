# Contributing to Neutral Trust Infrastructure:

We welcome community contributions. The most useful contribution this project can receive is not a
star, a mention or an endorsement: it is a technical evaluation or an integration with a real
workflow behind it.

---

## Start here: evaluate, then integrate, then contribute

| I want to… | Go here |
| :--- | :--- |
| run something in ten minutes | [First integration kit](docs/first-integration-kit.md) |
| see the core runtime in Python and Rust | [Quickstart](QUICKSTART.md) |
| integrate NTI into an application | [Integration and evaluation guide](docs/integration-and-evaluation.md) |
| evaluate the repository as an engineer | [Technical evaluation guide](docs/technical-evaluation-guide.md) |
| read or change the specification | <https://github.com/abisheakp197/nti-spec> |
| run the conformance tests and published vectors | [Technical evaluation guide §3](docs/technical-evaluation-guide.md#3-reproduction-commands) |
| report an interoperability defect | [open an issue](https://github.com/abisheakp197/Neutral-Trust-Infrastructure/issues/new) with the receipt, the command and the verdict you expected |
| write an independent implementation | [Technical evaluation guide §7](docs/technical-evaluation-guide.md#7-how-to-propose-an-integration); both verifiers are Apache-2.0 and the vectors are published |
| discuss an integration, or add yourself as an adopter | [ADOPTERS.md](ADOPTERS.md), then open an issue with the [integration proposal template](docs/technical-evaluation-guide.md#integration-proposal-template) |

A receipt that one implementation accepts and another refuses is the single most valuable bug report
this project can receive, because it tests the protocol rather than the implementation. Please include
the exit code and the verdict you expected.

For vulnerabilities, do not open a public issue: see [SECURITY.md](SECURITY.md).

---

## 0. Developer Certificate of Origin (DCO) — Required

**All commits MUST be signed off using `git commit -s` to comply with the Developer Certificate of Origin (DCO).**

Every commit in a pull request must contain a `Signed-off-by:` line with your real
name and email address, matching the commit author. The DCO is a lightweight
statement that you have the right to submit the contribution under the project's
open-source license. The full text is at
<https://developercertificate.org/>.

Add the sign-off automatically:

```bash
git commit -s -m "your commit message"
```

This appends a line such as:

```
Signed-off-by: Jane Doe <jane.doe@example.com>
```

If you forgot, amend the commit and force-push your branch:

```bash
git commit --amend -s
git push --force-with-lease
```

Pull requests whose commits lack a sign-off will fail the `DCO` check and cannot
be merged.

---

## 1. Licensing: DCO for Code, CSL for the Specification

**Code contributions use the Developer Certificate of Origin (DCO) exclusively; no separate CLA is required for code. All commits must be signed off using `git commit -s`.**

By signing off, you certify that you wrote the contribution or otherwise have the
right to submit it under the project's open-source license (Apache-2.0 for code,
Community Specification License 1.0 for the specification). You retain your
copyright; there is no copyright-assignment or relicensing agreement to sign for
code contributions.

Specification contributions are made under the Community Specification License
1.0 (CSL) framework, which includes the Community Specification Contributor
License Agreement. See [LICENSE-SPEC](LICENSE-SPEC) for the full text.

There is no CLA bot and no CLA check to pass for code contributions. The only
contributor-agreement requirement for code is the DCO sign-off described in
section 0.

---

## 2. How to Submit a Contribution

1. **Find or Open an Issue:** Check the project roadmap or existing issues before starting major work.
2. **Fork and Branch:** Create a feature branch off of `main` (e.g., `feature/vote-signing`).
3. **Run Tests Locally:** Ensure `cargo test` and `cargo build` pass cleanly before submitting.
4. **Submit a Pull Request:** Open a PR targeting the `main` branch with a clear title and description of your changes.
5. **Sign Off Your Commits:** Use `git commit -s` so each commit carries a DCO `Signed-off-by:` line (see section 0).

---

## 3. Contribution Standards

* **Keep PRs Scoped:** Submit small, focused PRs that solve a single problem rather than massive refactors.
* **Add Tests:** Any new feature or bug fix must include corresponding automated unit or integration tests.
* 
