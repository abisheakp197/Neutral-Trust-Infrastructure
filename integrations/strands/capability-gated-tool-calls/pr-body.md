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
