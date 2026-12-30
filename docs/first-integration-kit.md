# NTI first integration kit

This kit exists so an engineering team can install, run and integrate NTI **without arranging a
call first**. It is the shortest path from "this repository looks interesting" to "I have a signed
receipt, I verified it as a second party, and I know exactly which failures it catches".

- **Time:** about 10 minutes to a verified receipt; 30–60 minutes to finish the exercise and know
  whether NTI fits your architecture.
- **Cost:** no account, no key server, no cloud service, no meeting. Python and a shell.
- **What it is not:** a production deployment guide. The demonstrations are single-node reference
  implementations and §6 lists what they do not do.

If something here does not work on your machine, that is a bug worth reporting: see
[§G](#g-what-to-send-back). The commands below were executed on Linux with Python 3.13 and the
pinned dependency lock in this repository.

---

## A. First installation path

### A.1 Prerequisites

| Need | Why | Check |
| :--- | :--- | :--- |
| Python 3.10 or newer | prebuilt `ube-foundation` wheels target 3.10+; `nti-conformance` declares 3.9+ | `python3 --version` |
| `git` | clone the repository and the demonstration code | `git --version` |
| ~300 MB disk | virtual environment plus keys and bundles | — |
| Network once | `pip install` from PyPI; nothing after that | — |

Not required: Docker, a Rust toolchain, Node.js, a database, a GPU, an HSM, any credential. The
TypeScript verifier and the PostgreSQL/HSM paths are optional and are not part of this kit.

Rust is only needed if you build `ube-foundation` from source instead of using the wheel.

### A.2 Environment setup

```bash
git clone https://github.com/abisheakp197/Neutral-Trust-Infrastructure
cd Neutral-Trust-Infrastructure

python3 -m venv .venv
.venv/bin/python -m pip install --upgrade pip
```

Windows: use `.venv\Scripts\python.exe` in place of `.venv/bin/python`.

Pin the checkout before installing anything:

```bash
git checkout <the commit or tag your evaluation names>
git rev-parse HEAD        # record this SHA beside every result you publish
```

If no commit was named, record the `HEAD` you used. The fixture manifests in `interop/` pin their
own artifacts by SHA-256 independently of the checkout, so a reader can tell whether a result came
from the same bytes even when the repository commit differs.

### A.3 Dependencies

```bash
.venv/bin/python -m pip install --require-hashes -r requirements/receipt-conformance.txt
```

That single lock file pins every dependency with a hash: `ube-foundation` (the Rust ML-DSA-87
engine and its Python bindings), `cryptography`, `dilithium-py`, `pytest`, `build`. Using the lock
instead of an unpinned resolution means two engineers on two machines install identical bytes.

Then install the two Python packages from this repository, editable:

```bash
.venv/bin/python -m pip install -e packages/nti-conformance -e packages/nti-three-domain
```

**Install the verifier from the repository when you want the exact commit.** `pip install
nti-conformance` now gives `0.6.1`, published 2026-12-29, which accepts `--expected-payload-hash`
and contains `nti_conformance.reliance` for the receiver gate below. Installing `-e` from the
checkout is still what this kit does, because the flags and the cases you are about to run are the
ones in the checkout; a wheel is a convenience, not the pin. If `pip` resolves an older version,
`nti-conformance --version` will say so.

### A.4 Repository installation check

```bash
.venv/bin/python -c "import nti_conformance, nti_domain, ube_foundation; print('ok')"
```

```
ok
```

```bash
.venv/bin/python -m nti_conformance.cli --help | head -5
```

```
usage: nti-conformance [-h] [--alg ALG] [--public-key PUBLIC_KEY]
                       [--signature SIGNATURE] [--message MESSAGE]
                       [--receipt RECEIPT] [--pair A B] [--profile PROFILE]
```

### A.5 Demonstration startup

Each demonstration is a set of scripts plus a `demo.py` that runs every case, compares the verdict
with the verdict the case is supposed to produce, and exits non-zero if any case disagrees. There is
no server to start and nothing listens on a port.

```bash
cd examples/organization-evidence-exchange
../../.venv/bin/python demo.py
cd ../..
```

Expected tail:

```
  rotation-before    PASS          expected PASS          ok        signed by the old key before it was retired
  rotation-after     FAIL          expected FAIL          ok        signed by the old key after it was retired
  rotation-new-key   PASS          expected PASS          ok        signed by the replacement key

all cases behaved as expected
```

The other two domains:

```bash
cd examples/agent-to-agent-delegation && ../../.venv/bin/python demo.py && cd ../..
cd examples/machine-to-machine-reconciliation && ../../.venv/bin/python demo.py && cd ../..
```

Both end with `all cases behaved as expected`. Full expected output is in
[three-domain-quickstart.md](three-domain-quickstart.md).

### A.6 Producer-side execution

Organization A's side, on its own, from the example directory:

```bash
cd examples/organization-evidence-exchange
../../.venv/bin/python produce.py --scenario clean
```

```
org:alpha produced 1 bundle(s) in run/bundles
```

Scenarios: `clean`, `modified`, `missing-evidence`, `untrusted`, `replay`, `rotation`, `all`.

### A.7 Evidence bundle generation

`produce.py` writes a bundle per scenario. A bundle is an envelope, not a receipt:

```bash
../../.venv/bin/python -c "
import json
b = json.load(open('run/bundles/clean.json'))
print('schema   ', b['schema'])
print('domain   ', b['domain'])
print('bundle_id', b['bundle_id'])
print('receipt  ', b['receipt']['schema'], b['receipt']['receipt_id'])
print('attached ', sorted(b['attachments']))"
```

```
schema    nti.evidence.bundle/1
domain    org-to-org
bundle_id sha256:487b8ba6…bbc62
receipt   nti.receipt.pq/4 5f2c1a10-1000-4000-8000-000000000001
attached  ['observation']
```

The receipt id and the bundle id change on every run (`issued_at` and `bundle_id` cover it); the
schema names, the domain and the attachment set do not. If your ids differ, that is expected; if the
`schema` or `attached` values differ, something is wrong.

`bundle_id` is `sha256` over the canonical form of the receipt and its attachments. Editing any
byte of the envelope breaks it before verification starts.

**Transferring it is your job, not NTI's.** The bundle is a file; move it by whatever channel the
two parties already trust (SFTP, an object store, a queue, a service — `nti_domain.service` is one
option, see [three-domain-service.md](three-domain-service.md)).

### A.8 Receiver-side verification

Organization B's side. In the demonstration both sides share one machine, and `consume.py
--init-policy` writes B's policy from keys it was given. To see the boundary properly, use
[§B](#b-producer-to-receiver-workflow-two-trust-boundaries), which puts B in a separate directory
with its own policy and its own memory.

```bash
../../.venv/bin/python consume.py --bundle run/bundles/clean.json
```

```
PASS: org-to-org receipt=5f2c1a10-1000-4000-8000-000000000001
  issuer: org:alpha
  issuer_trust: PASS
  integrity: PASS
  authority: PASS
  effect_binding: PASS
  replay: PASS
  effect: provider_claim_only
```

`--json` gives the machine-readable report; the exit code is `0` PASS, `1` FAIL, `2` INCONCLUSIVE.

The overall verdict is always one of those three words. `reasons` says why the answer is not a clean
`PASS` and which repair it needs: `NOT_EVALUABLE` (the evidence to ask the question is absent or not
bound to this receipt, so supply it) or `STALE` (it was read and does not describe the instant, so ask
the source again). A layer the tool never reached reads `NOT EVALUATED`, which is a layer state and
not a fourth verdict. A `FAIL` usually carries `reasons: []`; it also carries `NOT_EVALUABLE` when a
layer above it refused the document, so the report names both the contradiction and the unasked
question.

### A.9 Expected output

| Case | Expected verdict | What it demonstrates |
| :--- | :--- | :--- |
| `clean` | `PASS` | intact bytes, accepted issuer, key valid at signing, receipt commits to the order B placed, not seen before |
| `modified` | `FAIL` | the effect was changed after signing; root and signature both fail |
| `missing-evidence` | `INCONCLUSIVE`, `reasons: ["NOT_EVALUABLE"]` | the observation B requires is absent: incomplete, not wrong |
| `untrusted` | `FAIL` | genuine signature from a key B never accepted |
| `replay` | `PASS` then `FAIL` | the same receipt twice; refused under the default `reject` policy |
| `replay-warn` | `PASS` | the same second delivery under a `warn` policy |
| `rotation-before` | `PASS` | a retired key still validates receipts dated before retirement |
| `rotation-after` | `FAIL` | a retired key is refused for receipts dated after retirement |
| `rotation-new-key` | `PASS` | the replacement key validates new receipts |

Two commands that cost nothing and answer the question this kit cannot answer for you — *what does a
`PASS` actually let me conclude?*

```bash
.venv/bin/python interop/uibc-eight/verify_cases.py    # 8/8 as expected
.venv/bin/python interop/uibc-eight/receiver.py --decided-at 2026-12-27T00:00:00Z  # the same evidence at a receiving gate
```

The first prints eight verdicts beside the `signer_identity` dimension: four of the eight cases
differ only in whether the receiver pinned a key, not in the evidence. The second applies one
receiver's policy and prints `ACCEPT_EVIDENCE_ONLY`, `HOLD` or `REFUSE`. Neither is a deployment;
they are the smallest artifacts that make the difference between *intact bytes* and *an admission*
visible before you write a line of integration code.

These are NTI's own fixtures. Running them is not UIBC code integration and not an independent
deployment: no organization's receiver, runtime or workflow is exercised, and no live reliance
decision is recorded. What they establish is narrower and worth having — that the verifier answers
these bytes as documented, and that a policy can be written down that turns those answers into a
bounded decision without turning a `PASS` into an admission.

### A.9.1 A reliance decision is recorded, and a HOLD is bounded

A verifier verdict answers a question about bytes. Your application still has to decide whether to
rely, and that decision is yours to record. `nti_conformance.reliance` is the reference
implementation: it writes an `nti.receiver.decision/1` record per case and validates the same
`nti.receiver.policy/1` document the evidence service loads. Read it, and write your own policy; the
point is the shape, not importing someone else's owner or deadline.

Copy [`interop/uibc-eight/receiver-policy.example.json`](../interop/uibc-eight/receiver-policy.example.json)
and replace every value with one your organization can defend. The policy is the same
`nti.receiver.policy/1` schema the service loads, extended with `receiver_id`, `evaluation`,
`hold` and descriptive `extensions`:

```json
{
  "schema": "nti.receiver.policy/1",
  "policy_id": "org:beta:reliance-gate:2026-12",
  "receiver_id": "org:beta",
  "domain": "org-to-org",
  "evaluation": { "policy": "authority-at-signing" },
  "hold": {
    "owner": "role:org-beta-trust-desk",
    "condition": "exchange the issuer public key out of band, then take a new decision over current evidence and policy",
    "condition_check": {
      "kind": "evidence-dimension",
      "dimension": "signer_identity",
      "state": "established"
    },
    "deadline_seconds": 604800
  }
}
```

`condition_check` is optional. Without it the condition is descriptive prose for a human owner.
With it, the receiver can evaluate one supported predicate over the evidence it already holds:
`evidence-dimension` reads a verifier dimension and expected state, and `evidence-reason-absent`
checks that a named reason is gone. An unsupported kind is refused at policy load, not silently
ignored. A satisfied predicate sets `hold.re_evaluation_required: true`; it never changes the
disposition or `accepted`. Acceptance still requires a new decision over current evidence and
policy.

```bash
.venv/bin/python interop/uibc-eight/receiver.py \
  --policy interop/uibc-eight/receiver-policy.example.json \
  --decided-at 2026-12-27T00:00:00Z --observed-at 2026-12-27T00:00:00Z \
  --case clean-no-pin --json --record /tmp/reliance-decision.json
```

The record keeps three things apart that are easy to collapse:

1. **The evidence verdict**, under `evidence` — copied from the verifier, never rewritten.
2. **Your disposition**, under `disposition`, and an `accepted` boolean that is true only for
   `ACCEPT_EVIDENCE_ONLY`.
3. **The instant your policy selected**, under `evaluation`, beside the other instants the evidence
   carries: the authority's effective window and `revoked_at`, the receipt's `issued_at`, the
   producer's `recorded_at`, your own observation and decision times, and `verifier_processing_at`
   (always `null`, because a wall clock is not an evaluation instant). If that instant is missing,
   the record says so and `decision_status` is `NOT_EVALUABLE`; a `PASS` without it is downgraded to
   a bounded hold rather than accepted.

A `HOLD` must name an owner, a condition and a deadline. Missing or blank metadata is
`decision_status: "NOT_EVALUABLE"` with `disposition: "REFUSE"` and the problems under
`hold.problems`. A deadline that has passed is `REFUSE` with `hold.state: "expired"`. Neither can
become `ACCEPT_EVIDENCE_ONLY` on its own: acceptance requires a new record over current evidence and
current policy.

To reproduce a decision later, re-read the same case with the recorded instant and the recorded
decision time:

```bash
.venv/bin/python interop/uibc-eight/receiver.py \
  --policy interop/uibc-eight/receiver-policy.example.json \
  --decided-at 2026-12-27T00:00:00Z --observed-at 2026-12-27T00:00:00Z \
  --case clean-no-pin --evaluate-at 2026-12-26T10:00:05Z --json
```

The evidence verdict and disposition must match the recorded decision; the only field expected to
differ is `evaluation.instant_source`, which now names `--evaluate-at`. If a fresh run disagrees
with the record, the difference is a finding about the evidence or the policy, not something to
edit into the record.

A single pinned key is a starting point, not an identity policy. Once you have more than one issuer,
give the gate your own `nti.trust.issuers/1` store. The key a receipt names is resolved against it,
and a key that is unknown, revoked before the receipt's `issued_at`, or claimed by two issuers is a
receiver `REFUSE` even when the signature is valid:

```bash
.venv/bin/python interop/uibc-eight/receiver.py \
  --policy interop/uibc-eight/receiver-policy.example.json \
  --trust-store interop/uibc-eight/trust-store.json \
  --decided-at 2026-12-27T00:00:00Z --json
```

Finally, a record you keep is worth more if you can show it to someone else. `--sign-key` attests
the record with your ML-DSA-87 key; the signature covers every member except `attestation`, and
`nti_conformance.reliance.verify_attestation(record, public_key)` checks it. The file must not be
group- or world-readable, and the attestation proves who decided, not that the decision was right:

```bash
.venv/bin/python interop/uibc-eight/receiver.py \
  --policy interop/uibc-eight/receiver-policy.example.json \
  --trust-store interop/uibc-eight/trust-store.json \
  --decided-at 2026-12-27T00:00:00Z \
  --sign-key /secure/org-beta-reliance.sk \
  --record /tmp/reliance-decision.json
```

### A.9.2 Issuer authority is not key recognition

A trust store answers whether a key belongs to an issuer the receiver accepts. It can also carry
the issuer's authority scope, which answers a different question: may this issuer speak for this
actor and capability? The two checks are recorded separately.

```json
{
  "issuer_id": "org:example-lab",
  "authority": {
    "capabilities": ["contract:expense-approval"],
    "actors": ["agent:browser-01@org:example-lab"]
  },
  "keys": [ ... ]
}
```

`capabilities` and `actors` are allow-lists; `"*"` is a wildcard; an absent member leaves that
dimension unconstrained. An absent `authority` object means key recognition only and is recorded as
`issuer_authorized: null`, not as permission. A key can be accepted and valid while the issuer's
scope excludes the action; the record then has `trust.accepted: true`,
`trust.issuer_authorized: false`, and `disposition: REFUSE` with
`reliance.reason: issuer_not_authorized_for_action`. The evidence verdict is untouched.

This is receiver policy, not receipt truth. A different receiver may accept the same evidence
because its issuer authority scope differs; that is the point of receiver-owned reliance.

### A.9.3 Evaluation time: asserted, receiver-selected, or missing

The supported evaluation policies are `authority-at-signing`, `authority-at-execution`,
`authority-at-acceptance`, and `authority-at-instant`. `authority-at-instant` requires
`evaluation.evaluate_at` in the policy; `--evaluate-at` can override it for a reproducible
re-run, but the policy must still name the instant. The record names
the selected instant, its source (`receipt.issued_at`, `observed_status.recorded_at`,
`acceptance.accepted_at`, or `--evaluate-at`), and its trust basis.

All four sources currently available are **asserted** time (signed by the receipt or its observer)
or **receiver-selected** time (chosen by policy). None is an independently witnessed timestamp:
`evaluation.trusted` is `false`, and `time_trust_basis` says why. Do not read `time_trust:
"asserted"` as “trusted”. A policy that requires a trusted checkpoint or an externally witnessed
timestamp is not expressible yet.

If the policy-selected member is missing, the instant is `null` and the decision is not an
acceptance: a `PASS` becomes a bounded `HOLD` with `decision_status: NOT_EVALUABLE`. Verifier wall
clock time is never substituted. `revoked_at` remains the effective time at which the issuing
authority declares withdrawal; it is never relabelled as a request, processing, observation or
acceptance time.

### A.9.4 One runner, two receivers, one evidence set

From a fresh environment, run:

```bash
.venv/bin/python tools/evaluator/run.py --full --out evaluator-result.json
```

The runner verifies the fixture manifests, runs the sealed and review vectors, compares the
reference receiver against [`tools/evaluator/expected-results.json`](../tools/evaluator/expected-results.json),
demonstrates two receivers reaching different dispositions over the same evidence, verifies an
attestation, and reproduces a decision from its recorded instant. It exits non-zero on a failed
check. Read [`tools/evaluator/README.md`](../tools/evaluator/README.md) for the pinned environment
and the published-wheel caveat.

The two-policy demonstration is the important one: the same `PASS` evidence is
`ACCEPT_EVIDENCE_ONLY` for a receiver whose issuer scope allows the capability, and `REFUSE` for a
receiver whose scope does not. NTI does not choose the receiver's policy.

### A.9.5 Policy extensions and attestation

A policy may carry descriptive metadata under a namespaced `extensions` key:

```json
"extensions": {
  "org.example.audit/ticket": { "critical": false, "value": "CHG-2026-12-27" }
}
```

It is recorded under `policy_extensions` and never changes a disposition. The `nti.*` namespace is
reserved; an unknown `nti.*` member, a malformed key, or a third-party extension marked
`critical: true` is refused, because this receiver cannot honour a critical instruction it does not
implement. Unknown top-level security-critical members are still refused outright.

An attested record names the receiver (`receiver.id`), the exact policy (`receiver.policy_digest`),
the evidence evaluated (`subject.receipt_digest` and `subject.report_digest`), the evaluation
instant, the trust reading, the disposition, and its own `record_digest`. A later decision can name
the earlier record in `supersedes`; records are never edited in place. The attestation proves who
signed and what they signed, not that the decision was correct.

### A.10 Cleanup and reset

```bash
rm -rf examples/*/run          # generated keys, bundles, reports, replay memory
rm -rf .venv                   # if you want the environment gone too
```

Notes before you reset:

- Everything a demonstration writes lives in `examples/*/run/`, which is gitignored.
- **Do not run `interop/wimse-v3/generate.py`** while exploring. It rewrites the published
  interoperability vectors; they are pinned on purpose.
- `run/keys/` holds demonstration private keys (mode `0600`). They are generated locally and are
  never committed. Do not reuse them for anything real.

---

## B. Producer-to-receiver workflow (two trust boundaries)

The point of this section: the receiver never trusts the producer's verification result, the
producer's tooling, or the producer's policy. It trusts its own keys, its own record of the order,
and its own memory of what it already accepted.

```
 org:alpha (producer)                         org:beta (receiver)
 --------------------                         -------------------
 produce.py                                   its own directory
 signs one receipt with its key               decides which issuers it accepts
 writes one bundle                            pins A's public key, received out of band
                                             hashes the order it placed itself
                    bundle file  ---------->  verifies with a separate verifier process
                                             records what it accepted
                                             decides what to do next
```

### B.1 Organization A generates execution evidence

```bash
cd examples/organization-evidence-exchange
../../.venv/bin/python produce.py --scenario clean
```

A's output is `run/bundles/clean.json` and its published key `run/keys/org-alpha-2026.pub`. A's own
report, `run/reports/clean.verdict.json`, is A grading its own homework. B does not read it.

### B.2 The evidence is exported

A bundle is one self-contained file. Copy it:

```bash
mkdir -p /tmp/org-beta/inbox
cp run/bundles/clean.json /tmp/org-beta/inbox/
```

### B.3 Organization B receives it and configures its own trust material

B needs three things A cannot supply:

1. **A public key, received out of band.** In this exercise, copy it; in a deployment, this is a
   procurement and key-management step.
2. **The order B actually placed.** B hashes this itself.
3. **Its own replay memory.** A file B owns.

```bash
cp run/keys/org-alpha-2026.pub /tmp/org-beta/      # the out-of-band channel, in this exercise
```

B writes its policy. `key_id` is `sha256` over the public key bytes, computed by B — not copied
from the receipt, which would let the receipt name its own key:

```bash
cd /workspace/project      # repository root
.venv/bin/python - <<'PY'
import hashlib, json, pathlib

inbox = pathlib.Path("/tmp/org-beta")
public_key = (inbox / "org-alpha-2026.pub").read_text().strip()
key_id = "sha256:" + hashlib.sha256(bytes.fromhex(public_key)).hexdigest()

policy = {
    "schema": "org-beta.evidence-policy/1",
    "trust_store": {
        "schema": "nti.trust.issuers/1",
        "policy_id": "org:beta:accepted-issuers:2026-12",
        "issuers": [{
            "issuer_id": "org:alpha",
            "keys": [{"key_id": key_id, "public_key": public_key, "status": "active"}],
        }],
    },
    "required_attachments": ["observation"],
    "replay_policy": "reject",
    "agreed_effect": {"order_id": "ORD-1041", "units": 2400,
                      "currency": "USD", "destination": "NL-AMS-01"},
}
(inbox / "policy.json").write_text(json.dumps(policy, indent=2, sort_keys=True) + "\n")
print("policy written, key_id", key_id[:20] + "…")
PY
```

```
policy written, key_id sha256:79057af547292…
```

### B.4 Organization B verifies independently

```bash
cd examples/organization-evidence-exchange
../../.venv/bin/python consume.py \
  --bundle /tmp/org-beta/inbox/clean.json \
  --policy /tmp/org-beta/policy.json \
  --replay-state /tmp/org-beta/replay.json
```

```
PASS: org-to-org receipt=5f2c1a10-1000-4000-8000-000000000001
  issuer: org:alpha
  issuer_trust: PASS
  integrity: PASS
  authority: PASS
  effect_binding: PASS
  replay: PASS
  effect: provider_claim_only
```

Nothing in that run used A's policy, A's trust store, A's replay memory or A's verdict.

### B.5 Inspect the verification report

Run it again with `--json`, or run it twice to see a replay:

```bash
../../.venv/bin/python consume.py --bundle /tmp/org-beta/inbox/clean.json \
  --policy /tmp/org-beta/policy.json --replay-state /tmp/org-beta/replay.json
```

```
FAIL: org-to-org receipt=5f2c1a10-1000-4000-8000-000000000001
  issuer: org:alpha
  issuer_trust: PASS
  integrity: PASS
  authority: PASS
  effect_binding: PASS
  replay: FAIL
    FAIL replay: 5f2c1a10-1000-4000-8000-000000000001 was already accepted
  effect: provider_claim_only
```

Change one number in B's `agreed_effect` (say `"units": 2000`) and run with a fresh
`--replay-state`:

```
FAIL: org-to-org receipt=5f2c1a10-1000-4000-8000-000000000001
  issuer: org:alpha
  issuer_trust: PASS
  integrity: FAIL
    FAIL action.payload_hash is b76fe596…8ab042, but the authorised effect is a4d04f24…d10da5:
      the receipt commits to an effect nobody approved
  authority: PASS
  effect_binding: FAIL
  replay: PASS
```

That is the most important pattern in this kit: **the receiver's own expectation is what makes the
comparison meaningful.** A producer cannot satisfy it by producing better evidence, and a receiver
that adopts the producer's expectation is checking nothing.

The full report, including every layer's reasons, is a JSON document:
`consume.py ... --json | python -m json.tool`, or `run/reports/<case>.verdict.json` for the demo's
own cases. `--json` output is stable, schema-tagged (`nti.three-domain.verdict/1`) and safe to store.

---

## C. Integration checklist

Work through this against your own application. Each row is a decision you have to make; NTI does
not make it for you.

1. **Identify the application event or action to represent.** One action with one effect: a tool
   call, a deployment, a delivery, a state transition. If you cannot name the effect digest, the
   receipt will record a claim you cannot check later.
2. **Identify the evidence producer.** The party that runs the signer and holds the private key.
   Usually the party performing the action. If it is a third party, say so in the evidence.
3. **Define the receiver and its trust configuration.** Who verifies, which issuers it accepts,
   which keys, and which attachments its policy requires. Written down, versioned, and owned by the
   receiver.
4. **Map existing identities and signing keys.** Decide whether the NTI signer identity is your
   existing service identity, a new key, or a key in an HSM. Decide how the public key reaches the
   receiver out of band, and how it is rotated and retired.
5. **Define authorization and delegation requirements.** Does the receiver need proof that somebody
   permitted the action? If yes, the authority document (`/5`, `/7`, or
   `agentic_datacenter.action_authorization/1`) must be produced and transferred beside the receipt,
   and its arguments must hash to the receipt's `action.payload_hash`.
6. **Generate the receipt.** After the action, with the effect digest, the decision, and an observed
   status that names its source and time.
7. **Transfer the evidence.** Bundle it, move it, keep the `bundle_id`. Decide whether a file, an
   object store or the HTTPS service is appropriate, and who can read it.
8. **Verify it independently.** A separate process, a separate package, the receiver's own trust
   store and expectation. Not the producer's verification, and not in the producer's process.
9. **Inspect failure and inconclusive outcomes.** Decide what your application does for each layer:
   refuse, hold for review, or accept with a flag. `INCONCLUSIVE` is not `FAIL`.
10. **Test replay behaviour.** Deliver the same receipt twice and a re-signed receipt once. Decide
    whether the receiver rejects, warns, or allows, and make that a written policy.
11. **Document operational assumptions.** Clock accuracy, key custody, retention of retired public
    keys, what an independent observation would require, and what the evidence still does not prove.

---

## D. First integration exercise

This exercise is deliberately not a unit test. It is the smallest complete workflow: one producer
with a key, one receiver with its own trust store and its own expectation, one bundle, a verdict,
and four ways for it to go wrong.

You will end up with:

- a signed `nti.receipt.pq/4` receipt and its bundle,
- a receiver that verifies it with keys it pinned itself,
- evidence that editing the bundle, editing the expectation, pinning the wrong key, and replaying
  the bundle each produce a different, specific refusal.

### D.1 Starting state

- The repository cloned, `.venv` created, dependencies from §A.3 installed, both packages installed
  editable from the repository.
- An empty working directory for your integration attempt. The scripts below import `nti_domain`
  from the installed package, so they do not need to live inside the repository.

### D.2 The producer: one action, one signed receipt

Save as `producer.py`:

```python
"""Organisation A: run one operation and export the evidence for it.

    python producer.py outbox/
"""
from __future__ import annotations

import json
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

from ube_foundation import PqcKeyPair

from nti_domain import receipts, transport


def now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def main(argv: list[str]) -> int:
    outbox = Path(argv[1])
    outbox.mkdir(parents=True, exist_ok=True)

    key = PqcKeyPair()
    effect = {"delivery_id": "DEL-77", "units": 120, "destination": "SG-SIN-02"}
    response = {"accepted": True, "units": 120}

    receipt = receipts.build(
        action=receipts.action(
            actor="agent:pick@org:acme",
            capability_id="contract:DEL-77",
            capability_token_ref="tok-DEL-77",
            effect=effect,
            signer_id="org:acme",
        ),
        decision="Allow",
        observed_status=receipts.observed_status(
            reported_mode="policy_constant",
            reason_code="executed",
            source_id="host:acme:worker-3",
            response=response,
            recorded_at=now(),
        ),
        signing_key=key,
        receipt_id=str(uuid.uuid4()),
        issued_at=now(),
    )
    bundle = transport.Bundle(
        domain="org-to-org",
        receipt=receipt,
        attachments={
            "observation": {
                "source": "host:acme:worker-3",
                "kind": "provider_observation",
                "note": "A's own host log; not an independent measurement",
            }
        },
        created_at=now(),
        producer="org:acme",
    )
    bundle.write(outbox / "DEL-77.bundle.json")
    (outbox / "org-acme.pub").write_text(key.public_key_hex() + "\n", encoding="utf-8")
    (outbox / "DEL-77.effect.json").write_text(
        json.dumps(effect, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    print("bundle    :", outbox / "DEL-77.bundle.json")
    print("bundle_id :", bundle.bundle_id)
    print("receipt_id:", receipt["receipt_id"])
    print("signer    :", receipt["signing_key_id"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
```

What it uses, and nothing else: `receipts.action()` (derives the effect digest),
`receipts.observed_status()` (derives the response digest), `receipts.build()` (canonical bytes,
Merkle root, ML-DSA-87 signature), `transport.Bundle` (content id over receipt and attachments).

### D.3 The receiver: its own keys, its own expectation, its own memory

Save as `receiver.py`:

```python
"""Organisation B: verify what arrived, using only material B owns.

    python receiver.py inbox/
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

from nti_domain import receipts, replay, transport, verify


def key_id(public_key_hex: str) -> str:
    """The rule a receipt uses to name a key: sha256 of the public bytes."""
    return "sha256:" + hashlib.sha256(bytes.fromhex(public_key_hex)).hexdigest()


def main(argv: list[str]) -> int:
    inbox = Path(argv[1])

    # 1. Material B already holds, not material that arrived in the bundle.
    public_key = (inbox / "org-acme.pub").read_text(encoding="utf-8").strip()
    effect = json.loads((inbox / "DEL-77.effect.json").read_text(encoding="utf-8"))
    trust_store = {
        "schema": "nti.trust.issuers/1",
        "policy_id": "org:beta:accepted-issuers:2026-12",
        "issuers": [
            {
                "issuer_id": "org:acme",
                "keys": [{"key_id": key_id(public_key), "public_key": public_key, "status": "active"}],
            }
        ],
    }

    # 2. The bundle is the envelope; verification runs on the receipt inside it.
    try:
        bundle = transport.read(inbox / "DEL-77.bundle.json")
    except transport.BundleError as exc:
        print("not adjudicated: the envelope does not match its content id:", exc)
        return 65
    receipt_path = inbox / "DEL-77.receipt.json"
    receipt_path.write_text(json.dumps(bundle.receipt, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    # 3. B's own expectation of the effect, hashed by B.
    expected = receipts.digest_of_effect(effect)

    result = verify.verify_receipt(
        receipt_path=receipt_path,
        trust_store=trust_store,
        domain="org-to-org",
        expected_effect=expected,
        replay_store=replay.ReplayStore(inbox / "replay.json", policy="reject"),
        effect_description="the delivery B ordered",
    )
    print("final     :", result.final, "(exit", str(result.exit_code) + ")")
    for layer in result.layers:
        print(f"  {layer.name:18} {layer.verdict:13} {'; '.join(layer.reasons)}")
    (inbox / "DEL-77.verdict.json").write_text(
        json.dumps(result.as_dict(), indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return result.exit_code


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
```

### D.4 Run it

From the repository root, with the repository's virtual environment:

```bash
.venv/bin/python producer.py /tmp/kit-inbox
```

```
bundle    : /tmp/kit-inbox/DEL-77.bundle.json
bundle_id : sha256:d4a3452a…c51d93
receipt_id: 30264b0d-812c-4ed0-a406-8317cf4b4f00
signer    : sha256:2f1ecf2e…97ca0a1
```

The `bundle_id` and `receipt_id` differ on every run: the producer generates a fresh key and a fresh
receipt id. Everything else is deterministic.

```bash
.venv/bin/python receiver.py /tmp/kit-inbox
```

```
final     : PASS (exit 0)
  issuer_trust       PASS
  integrity          PASS
  authority          PASS
  effect_binding     PASS
  replay             PASS
```

Every row in D.5 was executed against the code above on 2026-12-26, with the outputs shown; the two
ids you see will differ from these because the producer mints a key and a receipt id per run.

### D.5 Verification criteria

The exercise is complete when you have reproduced all five of these. Each is a different layer
failing for a different reason, and that difference is the product.

| # | Do this | Expected |
| :--- | :--- | :--- |
| 1 | `python receiver.py /tmp/kit-inbox` | `PASS (exit 0)`, all five layers `PASS` |
| 2 | run it again, same directory | `FAIL (exit 1)`, `replay FAIL`: `… was already accepted` |
| 3 | edit `units` in `DEL-77.effect.json`, delete `replay.json`, run again | `FAIL (exit 1)`, `integrity FAIL` naming both digests, `effect_binding FAIL` |
| 4 | replace `org-acme.pub` with a different public key, delete `replay.json`, run again | `FAIL (exit 1)`, `issuer_trust FAIL … is not registered for 'org:acme'`, `integrity INCONCLUSIVE` (no accepted key to verify with) |
| 5 | edit `decision` inside `DEL-77.bundle.json`, delete `replay.json` and `DEL-77.receipt.json`, run again | not adjudicated, exit `65`: `the envelope does not match its content id` |

For row 4, generate a stranger's key with
`.venv/bin/python -c "from ube_foundation import PqcKeyPair; print(PqcKeyPair().public_key_hex())"`.

Observed output for row 4:

```
final     : FAIL (exit 1)
  issuer_trust       FAIL          key_not_registered_for_issuer: sha256:… is not registered for 'org:acme'
  integrity          INCONCLUSIVE  no accepted key to verify with this receipt
```

Note what row 4 does **not** say. It does not say the signature is invalid. The signature is
perfectly valid; the receiver simply never agreed to trust that key. That distinction is the reason
the layers are separate.

### D.6 Known limitations of this exercise

- Both parties run on one machine. The trust boundary is real (separate code, separate state) but
  the filesystem boundary is not.
- The producer generates a new key per run. A deployment persists it, and eventually moves it behind
  an HSM or KMS; `nti_domain.keys.FileKeyProvider` refuses a private key readable beyond its owner,
  and `keys_hsm` is the PKCS#11 seam. Neither is a production key-management story.
- The observation attachment is the producer's own host log. It is labelled
  `provider_observation`, the report says `provider_claim_only`, and nothing here makes it
  independent. To move a claim to `confirmed_by_observation` you need a record from another
  operator — see the machine-to-machine domain.
- There is no authority document in this exercise. The `authorization` layer is absent, not `PASS`;
  the agent-to-agent domain shows what it takes to reach an `authorization PASS`.
- Replay memory is one JSON file. Two receivers with two files each accept the same receipt once.
- Exit code `65` is the receiver's own convention here (`transport.BundleError`); the verifier's own
  usage and data errors also use `64`/`65`. Whatever your application does with it, do not turn it
  into `FAIL`: "I could not read this" and "this is contradicted" are different operational events.

### D.6.1 The receiver's own revocation record

One layer of the exercise is deliberately absent: this producer never withdraws anything, so nothing
here asks *when the receiver applied a withdrawal*. In a real workflow that question arrives, and it
is the receiver's to answer. The authority's `revoked_at` is a claim about the grant; it says nothing
about what B had done when it answered.

The record B keeps is an `nti.revocation.application/1` document signed with B's own key:

```bash
# in the eleven published cases, this is what changes the answer
.venv/bin/python interop/revocation-application/verify_cases.py --verifier both
# and in the seventeen positional cases, one log orders both events
.venv/bin/python interop/verifier-ordering/verify_cases.py --verifier both
```

`applied-before` fails the decision, `applied-after` leaves it standing, and every case where the
order cannot be established reads `INCONCLUSIVE` rather than guessing. The full contract — fields,
clock provenance, the reason codes, what it does not prove — is §9 of the
[integration and evaluation guide](integration-and-evaluation.md#9-revocation-ordering-the-receivers-own-record).

If your application stores a decision, store the record beside it. It is the only artefact that can
answer later when you applied a withdrawal, and losing it turns a question with an answer into one
without.

### D.7 Troubleshooting

| Symptom | Cause | Fix |
| :--- | :--- | :--- |
| `ModuleNotFoundError: nti_domain` | the packages were not installed from this repository | `.venv/bin/python -m pip install -e packages/nti-conformance -e packages/nti-three-domain` |
| `ModuleNotFoundError: nti_conformance` when verifying | the verifier is not on `PATH` for the process that runs `verify_receipt` | install `-e packages/nti-conformance` in the same environment, or set `NTI_CONFORMANCE=/path/to/nti-conformance` |
| `unrecognized arguments: --expected-payload-hash` | an old `nti-conformance` (0.5.1 or earlier) is shadowing the repository copy | `nti-conformance --version`; reinstall from the repository or upgrade to 0.6.1 |
| `PASS` where you expected `FAIL` on replay | a new `--replay-state`/`replay.json` was used, or the file was deleted | reuse the receiver's own state file |
| `the envelope does not match its content id` | the bundle was edited after it was built | rebuild the bundle; editing the receipt means re-signing |
| `key_not_registered_for_issuer` | B pinned a different key than the one that signed | exchange the public key out of band again; check the `.pub` file is the producer's |
| `INCONCLUSIVE` on `authority` | the observed status has no provenance, or is stale | include `source_id`, `recorded_at` and a fresh `--max-status-age` |

---

## E. Founder-assisted installation model

This is a description of an **optional** support process for early evaluators. No organisation has
accepted it, and nothing in this section is a claim that anyone has. It is written down so the
process is not improvised per conversation.

| Step | Who | What happens | What it is not |
| :--- | :--- | :--- | :--- |
| 1 | External engineer | reads this kit and the [integration guide](integration-and-evaluation.md) | not a sales call |
| 2 | External engineer | runs §A and §D independently, on their own machine, without telling anyone | the only step that counts as a reproduction |
| 3 | External engineer | identifies one real workflow in their own architecture where the evidence would help | not a request to adopt NTI broadly |
| 4 | Maintainer | answers technical questions in the public issue tracker, and helps debug a specific failure if one is reported with the receipt, the command and the expected verdict | not a services engagement, not an NDA, no private roadmap |
| 5 | External engineer | attempts the smallest integration that proves or disproves the value | not a pilot commitment |
| 6 | Both | write down the result, including limitations and what did not work, in the issue or a pull request | not a customer story, no logo, no quote without written permission |
| 7 | External engineer | decides whether to run it again on a second workflow | — |

Maintainer-side commitments, stated so they can be held to:

- Questions in the issue tracker are answered as time allows, with the answer in public where it is
  technically useful to the next reader.
- A reported verdict difference between two implementations is treated as a defect report, not as
  user error, until it is shown otherwise.
- Nothing is claimed about an evaluation until the evaluator publishes it themselves.
- Nobody is asked for a logo, a quote, a star, or a mention.

What the maintainer will not do: run the evaluation for you, send credentials, or sign anything on
your organisation's behalf. If a workflow needs a decision about trust material that your
organisation has not made, that decision is the integration.

### E.1 What still stands between this kit and an independent receiver

The kit is written so a receiver can run every step without the maintainer. It is not evidence that
one has. The remaining items are external by construction:

| Needed for | State |
| :--- | :--- |
| a pinned artifact that contains `nti_conformance.reliance` and the receiver gate | `nti-conformance==0.6.1` on PyPI contains both, and its content digests match a local build of the tag (`reports/releases/0.6.1.json`) |
| a reproducible evaluator run | `tools/evaluator/run.py` verifies manifests, fixtures, receiver decisions, attestation and reproduction, and exits non-zero on failure |
| a published expected matrix | `tools/evaluator/expected-results.json` names the reference policy and its dispositions; a different receiver policy may differ |
| an evaluator report format | `docs/evaluator-report-template.md` keeps maintainer, independent-reproduction and operational-integration claims separate |
| a receiver policy the organisation can defend | the shape is in §A.9.1; the owner, condition and deadline must be the receiver's, and no template value counts as a decision |
| a trust store with the issuers the receiver actually accepts | `interop/uibc-eight/trust-store.json` is an example with two synthetic issuers and wildcard authority; a real store requires the out-of-band key exchange this kit cannot perform for you |
| a first live reliance decision | must be taken by the receiver over its own evidence; the fixtures here are NTI's, and running them is not a deployment |
| independent reproduction of that decision | requires the receiver's recorded `--decided-at`, `--observed-at` and evaluation instant, all of which the record carries |
| cross-language checking of a signed record | `verify_attestation` is the Python reference; a TypeScript verifier for `nti.receiver.decision/1` is not yet in `nti-verify-ts` |

The three evidence levels are not interchangeable:

| Level | What it means |
| :--- | :--- |
| Maintainer verification | the author ran the kit on the author's machine |
| Independent technical reproduction | an external engineer ran the kit on their own machine and published the result |
| Operational integration | an organisation used NTI in a live workflow and recorded its own reliance decision |

Running this kit is maintainer verification until someone else runs it. Passing fixtures is not
adoption, and no section of this kit claims an independent reproduction or a live reliance decision.

None of these is a reason to describe the integration as complete. The honest statement after
running this kit is: the commands, the policy shape, the bounded hold, the machine-checkable
condition, the recorded instant, the trust-store key and issuer-authority resolution, and the
optional attestation have been exercised against NTI's fixtures on this machine. Whether a second
organisation's policy and trust store produce the same reading is the test only that organisation
can run.

---

## F. Where to go next

| You want | Go here |
| :--- | :--- |
| the full integration surface (trust config, storage, replay, limits) | [integration-and-evaluation.md](integration-and-evaluation.md) |
| to evaluate the repository as a whole, with test counts | [technical-evaluation-guide.md](technical-evaluation-guide.md) |
| the other two domains, with authority and observation | [three-domain-quickstart.md](three-domain-quickstart.md) |
| to know what a receipt does not prove, in full | [blog/what-an-agent-receipt-does-not-prove.md](blog/what-an-agent-receipt-does-not-prove.md) |
| the protocol detail | [three-domain-architecture.md](three-domain-architecture.md) and the [NTI-1 draft](https://github.com/abisheakp197/nti-spec) |

## G. What to send back

If a step in this kit fails on your machine, that is worth an issue. Include:

- the command you ran,
- the complete output, including the exit code,
- your OS and `python3 --version`,
- `pip freeze | grep -E "nti|ube|cryptography|dilithium"`,

Open it at <https://github.com/abisheakp197/Neutral-Trust-Infrastructure/issues/new>. A receipt that
one implementation accepts and another refuses is the most valuable report this project can receive,
because it is the only kind of report that tests the protocol rather than the implementation.
