# PR: strands-agents/samples

**Target:** `python/05-technical-use-cases/capability-gated-tool-calls/`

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

The gate is plain Python on top of the SDK. Grants are a frozenset in the
application, so the decision does not depend on the prompt, or on the model
being willing to refuse.

## Why

`BeforeToolCallEvent.cancel_tool` is the natural place to stop an unauthorised
action, but there is no sample showing it used for authorisation rather than
for logging or retries. With open-weight models released for commercial
fine-tuning, refusal behaviour is editable by the deployer; a capability check
held by the application is not.

## How it is tested

```bash
python capability_gate.py --demo
```

runs without a model or AWS credentials and prints:

```
read_document  ALLOW  granted
run_shell      DENY   no cap
               cancelled: Denied: tool.run_shell (no cap)

2 decisions recorded for analyst-agent
```

The agent path needs Bedrock access to `amazon-ergo-1-0` and was not run
here; it drives the same hook the demo exercises.

## Notes for reviewers

- `plugins=[gate]` is the only wiring; no SDK changes, no subclassing.
- No third-party dependency: `strands-agents` only. `signed_decisions.py` is an
  optional extra that installs one, and deleting it leaves the sample working.
- `samples-catalog.json` is updated and `samples.json` is the regenerated
  output, so `node generate-samples-manifest.mjs` is a no-op on this branch.
- `node --test generate-samples-manifest.test.mjs` is 14/14 on this branch.
```
