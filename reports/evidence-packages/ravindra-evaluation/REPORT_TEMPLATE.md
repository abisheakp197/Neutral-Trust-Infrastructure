# Evaluation report — template

Fill this in and send it back with `results/all.json`. Short is fine. A report
that says "area 5 disagreed with our reading" is more useful than one that says
"all good".

## 1. What you ran

| | |
| :--- | :--- |
| Commit (`git rev-parse HEAD`) | |
| Tag, if any | |
| `nti-conformance` version (`pip show nti-conformance`) | |
| Python version | |
| Node version, or "none" | |
| Date | |
| Operating system | |

## 2. Result

```
64 records, <n> mismatches
```

If `n` is not 0, list each `MISMATCH` line verbatim and the field it named.

## 3. Did the manifests verify?

```
for m in interop/*/MANIFEST.sha256 interop/external/*/MANIFEST.sha256; do
  (cd "$(dirname "$m")" && sha256sum -c MANIFEST.sha256 --quiet) || echo "FAILED $m"
done
```

Any `FAILED` line, quoted.

## 4. Where you disagree with a rule, not a result

The most useful section. For each rule you would decide differently, name the
case, the rule, what NTI answers, what you would answer, and why. Examples of
legitimate disagreements:

- you would treat a revocation the receiver has not applied as `FAIL`, not
  `INCONCLUSIVE`;
- you require a second, independent observation before a `PASS` is admissible;
- you do not accept a status source the receipt names, and want it pinned by the
  receiver instead.

## 5. Where the case set is thin for your use

Which of your workflows would need a case that does not exist — a key in an HSM,
a status source behind mutual TLS, a receipt from a device with no clock, a
delegation chain longer than the four the cases use.

## 6. Verdict on the package

- [ ] Reproduced as documented
- [ ] Reproduced, with the differences listed above
- [ ] Could not reproduce — blocked at (step), reason

## 7. Permission

- [ ] This report may be published with our name
- [ ] This report may be published anonymously
- [ ] This report is for the maintainers only

Nothing is added to `ADOPTERS.md` on the strength of this report alone; an
adoption entry needs usage in a real workflow and explicit permission.
