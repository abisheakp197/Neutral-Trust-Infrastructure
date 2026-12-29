# NTI independent evaluator report

Complete this template only for an evaluation you actually ran. Do not fill in
an organisation, result or conclusion on someone else's behalf. Return it with
`evaluator-result.json` and any fixture files you used. Remove secret keys and
personal data before publishing.

## 1. Evaluator

| Field | Value |
| :--- | :--- |
| Organisation | |
| Team or role | |
| Evaluation date | |
| Public contact (optional) | |
| Independent of the NTI author? | yes / no / declined to state |

## 2. Environment

| Field | Value |
| :--- | :--- |
| Operating system and version | |
| Python version | |
| Node.js version, if used | |
| CPU architecture | |
| Container image or host notes | |
| Network access used during install | |

## 3. Source and integrity

| Field | Value |
| :--- | :--- |
| Repository URL | |
| Commit evaluated (`git rev-parse HEAD`) | |
| Working tree clean? | yes / no |
| `interop/uibc-eight/MANIFEST.sha256` result | pass / fail |
| Other manifests checked | |
| Published wheel used? | no, repository source at the pin / yes, `nti-conformance` 0.6.1 from PyPI |

## 4. Commands executed

Paste the exact commands, including `--decided-at` and any policy or trust-store
paths. Do not summarise a command you did not run.

```bash
# install

# fixture checks

# receiver decisions

# attestation

# tests
```

## 5. Results

| Check | Expected | Observed | Pass? |
| :--- | :--- | :--- | :--- |
| UIBC sealed eight | 8/8 | | |
| Review vectors | 21/21 | | |
| Receiver expected matrix | all rows match | | |
| Two policies over one evidence | accept + refuse | | |
| Attestation verification | valid accepted, tampered rejected | | |
| Reproduction from recorded instant | same disposition and evidence | | |
| Python suites (`--full`) | all pass | | |
| TypeScript tests and build, if run | all pass | | |

Skipped tests and exact reasons:

| Test or suite | Reason | Could it run here? |
| :--- | :--- | :--- |
| | | |

## 6. Receiver policy

Describe the policy you configured, not the reference policy:

| Field | Value |
| :--- | :--- |
| `policy_id` | |
| `receiver_id` | |
| Trust store or trust anchors | |
| Issuer authority scope | |
| Evaluation policy and instant source | |
| HOLD owner, condition and deadline | |
| Where this policy is stored and who approved it | |

## 7. Receiver decisions

| Case | Evidence verdict | Disposition | Decision status | Trust reading | Reliance reason |
| :--- | :--- | :--- | :--- | :--- | :--- |
| | | | | | |

State whether any decision is a live reliance decision over evidence your
organisation produced or received in its own workflow. If not, say so.

## 8. Differences from expected results

For each difference: case, expected value, observed value, command, and whether
you believe the difference is in the evidence, the receiver policy, the trust
store, the environment or the documentation.

| Case | Field | Expected | Observed | Diagnosis |
| :--- | :--- | :--- | :--- | :--- |
| | | | | |

## 9. Limitations

List what this evaluation did not cover. Common items: no live workflow, no
independent issuer trust material, no HSM, no PostgreSQL, no TypeScript
receiver-decision implementation, no external audit, no performance or scale
test.

## 10. Conclusion

Separate the three levels:

- **Maintainer verification:** did the author run the kit? (not independence)
- **Independent technical reproduction:** did you reproduce the checks on your
  own machine? What matched and what did not?
- **Operational integration:** did your organisation use NTI in a real workflow
  and record its own reliance decision? If not, do not claim it.

Your conclusion:

```text

```

## 11. Permission and publication

- May this report be published? yes / no
- May your organisation be named? yes / no
- May the `evaluator-result.json` be published? yes / no
- Redactions made:
