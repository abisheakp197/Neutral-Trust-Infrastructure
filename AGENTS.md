# AGENTS.md

Operational notes for agents working across the NTI repositories.

## Repository layout

| Repo | Package | Role |
|---|---|---|
| `Neutral-Trust-Infrastructure` | `ube-foundation` | Rust/PyO3 core (maturin, abi3) |
| `Openhands---nti` | `openhands-nti` | OpenHands SDK guardrail |
| `crewai-nti` | `crewai-nti` | CrewAI middleware |
| `langchain-nti` | `langchain-nti` | LangChain callback/layer |
| `autogen-nti` | `autogen-nti` | AutoGen wrapper |

## Release flow

Core publishes on GitHub Release publication, not on tag push: `release.yml`
triggers on `release: types: [published]`, so pushing `v*` creates the tag and
runs nothing. Wrappers behave the same way (`release: types: [published]`).
Publishing a Release is therefore the irreversible step for both: it builds the
wheels and uploads to PyPI, and a PyPI version number cannot be reused.

Wrapper PyPI publishing uses OIDC trusted publishing. The PyPI publisher is
configured **without** an environment name, so `publish.yml` must not declare
`environment: pypi` — otherwise the OIDC `sub` claim gains an `:environment:pypi`
suffix and PyPI rejects it as `invalid-publisher`.

## Versioning

`pyproject.toml` is the **only** place a wrapper version is declared. Each
`__init__.py` derives `__version__` from installed metadata:

```python
try:
    __version__ = _version("crewai-nti")
except PackageNotFoundError:
    __version__ = "0.0.0+unknown"
```

Bumping a wrapper means editing `pyproject.toml` alone — never a version string
in `__init__.py`. The `0.0.0+unknown` sentinel only appears in a source tree that
was never installed; `tests/test_version.py` fails if it reaches a real install,
and `Openhands---nti`'s publish workflow asserts the same before uploading.

This replaced a hand-maintained duplicate string that silently diverged:
`crewai-nti` 0.1.1 and `langchain-nti` 0.1.2 shipped wheels reporting a version
one release behind their own dist-info.

## Core API surface (ube-foundation 0.1.9)

`PqcKeyPair` has **no** `generate()` — construct it directly. Keys are ML-DSA-87
(public key 2592 bytes). Identity binding goes through the engine, not the key:

```python
engine = TrustEngine()
engine.register_pqc_identity_key(actor, key_pair.get_public_key_bytes())
```

`canonical_json_bytes` is a Rust-internal helper, not a Python export.

Each wrapper exposes a different verification entry point, and all fail closed by
**raising `PermissionError`** in strict mode (the default) rather than returning
`False`:

| Wrapper | Method | Contract |
|---|---|---|
| crewai | `verify_tool_execution(tool, input)` | signs internally, evaluates capability |
| langchain | `verify_tool_response(payload)` | verify a payload from `sign_output()` |
| autogen | `verify_message(capability, msg, sig)` | caller must sign `json.dumps(msg, sort_keys=True)` |

autogen also refuses unsigned messages outright (`require_signature=True`), so a
signature must be passed explicitly. Do not assume a `check_capability()` method —
it does not exist on any of them.

## Testing

Wrappers install with `pip install -e ".[dev]"` and run `pytest -q`.
`Openhands---nti/tests/conftest.py` calls `pytest.importorskip` on
`openhands.sdk.tool.tool`, which skips the whole suite when the SDK is absent —
tests only meaningfully run under the `.[dev]` extra.

When verifying published artifacts, pass `--no-cache-dir` and pin exact versions:
PyPI's CDN can serve a stale `info.version` for a minute or two after upload.

## Tooling that survives `/tmp` wipes

`/tmp` is cleared between sessions here, which silently removed venvs mid-build
twice. Keep tooling under `$HOME`: `~/.venvs/ci` (maturin, uv, pytest) and a
per-version install venv such as `~/.venvs/v42` holding the wheel under test.
`maturin build` needs cargo on `PATH` and the pinned toolchain:
`PATH="$HOME/.cargo/bin:$PATH" RUSTUP_TOOLCHAIN=1.90.0 maturin build --release --out ../dist`.

The feature that compiles the Python bindings is `python`, not
`python-bindings`.

## Verifying against Agentic-Datacenter's own tools

`gate check` and `gate advise` are the upstream oracle, and `advise` is stricter
than the interface suite. Point `ADC_GATE_COMMAND` at the *working tree*, not a
clone of `main`, or you are testing the last release rather than your change.
`advise` expects: a sound step allowed, `premises.approval == "one_operator"`
answered `VERIFY` with one approver, a false `authority(<principal>, <contract>)`
premise refused with `authority` among `reason_codes`, and an unestablishable
premise answered `ABSTAIN`. `ADC_GATE_VERIFIES_MANDATES=1` exercises the
signed-mandate path, which is not implemented.

## Commit messages with backticks

`git commit -m "... `Foo` ..."` in a shell expands the backticks and silently
deletes the quoted text from the message. Write the message to a file and use
`git commit -F`, then amend if it already landed.

## Agentic-Datacenter agreement, and how to check it

The gate adapter now decides authority from the request's own signed statements
(`mandate_statements`, `action_authorizations`), not from the policy file. Its
rules live in `integrations/agentic-datacenter/mandates.py` and
`authorizations.py`, ports of ADR 0039/0040/0048/0049.

- Vectors are fetched at a pinned commit in `.github/workflows/adc-vectors.yml`
  (`ADC_COMMIT`). Bump it deliberately: "agrees with upstream" means "agrees with
  that revision", and a reader can check the claim.
- Local runs need their published files, not their package:
  `mandates_vectors.py` takes both mandate vector files; `authorizations_vectors.py`
  takes the action-authorization file.
- Their tools drive the adapter by spawning it, so a full `bench run --tier quick`
  costs ~75 s per scenario here (210 scenarios). Use `--scenario OP-03` for a card
  in minutes.
- `ADC_GATE_VERIFIES_MANDATES=1` makes their binding withhold the authority
  premise; the adapter decides from statements either way and refuses when the
  premise and the statements disagree.
