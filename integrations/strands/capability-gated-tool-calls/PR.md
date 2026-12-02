# PR: strands-agents/samples

**Target:** `python/05-technical-use-cases/capability-gated-tool-calls/`
**Branch:** `feat/capability-gated-tool-calls`

## Title

```
feat(python): add capability-gated tool calls sample
```

## Body

```markdown
## What

A single-agent sample that authorises tool calls outside the model. The agent
holds one capability (`tool.read_document`); when it asks for `run_shell`, the
call is cancelled in `BeforeToolCallEvent` and the tool never runs.

Each decision is signed with ML-DSA-87 and verified offline with only the
issuer's public key, so an auditor can check the denial without trusting the
process that produced it.

## Why

`BeforeToolCallEvent.cancel_tool` is the natural place to stop an unauthorised
action, but there is no sample showing it used for authorisation rather than
for logging or retries. With open-weight models released for commercial
fine-tuning, refusal behaviour is editable by the deployer; the capability
check is not, provided it lives outside the weights.

## How it is tested

```bash
python capability_gate.py --demo
```

runs without a model or AWS credentials and prints:

```
read_document  ALLOW  granted
run_shell      DENY   no cap
               cancelled: Denied by NTI: tool.run_shell (no cap)

verify with the public key only:
  tool.read_document       True
  tool.run_shell           True
  forged DENY -> ALLOW     False
```

The agent path needs Bedrock access to `amazon-ergo-1-0` and was not run
here; it drives the same hook the demo exercises.

## Notes for reviewers

- `plugins=[gate]` is the only wiring; no SDK changes, no subclassing.
- No third-party dependency: `strands-agents` only. An earlier revision used an
  external policy engine; that is gone. `signed_decisions.py` is an optional
  extra that installs one, and deleting it leaves the sample working.
- `samples-catalog.json` is updated and `samples.json` is the regenerated
  output, so `node generate-samples-manifest.mjs` is a no-op on this branch.
```
