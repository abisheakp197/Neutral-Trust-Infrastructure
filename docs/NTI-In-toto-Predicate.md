# NTI × in-toto: an agent-tool-call predicate

**Status:** Draft proposal, for submission to `in-toto/attestation`
**Proposed type URI:** `https://in-toto.io/attestation/agent-tool-call/v0.1`
**Scope:** How an NTI decision receipt is expressed as an in-toto attestation
**Audience:** in-toto maintainers, supply-chain security reviewers, implementers

---

## 1. Why a new predicate

in-toto answers "what was built, by whom, from what". It has predicates for
provenance, test results, vulnerabilities, SBOMs and runtime traces. None of
them records a **governance decision about an action taken at runtime by an
autonomous agent**.

`runtime-trace/v0.2` is the closest, and it does not fit:

| | runtime-trace | this predicate |
| --- | --- | --- |
| Records | syscall/network events observed by a monitor | one tool invocation and the verdict on it |
| Verdict | none — it reports that something happened | `allow` / `deny` / `abstain`, with the policy that produced it |
| Authority | none | the mandate or capability the principal held |
| Audience | "was the build hermetic" | "was this agent permitted to do that" |

SLSA covers the build. Nothing in the current predicate set covers the moment
an agent spends money, writes a file, or calls an API.

## 2. Envelope

An in-toto Statement, wrapped in DSSE, as usual:

```json
{
  "_type": "https://in-toto.io/Statement/v1",
  "subject": [
    { "name": "mcp-server-filesystem", "digest": { "sha256": "<tool artifact digest>" } }
  ],
  "predicateType": "https://in-toto.io/attestation/agent-tool-call/v0.1",
  "predicate": { }
}
```

DSSE `payloadType`: `application/vnd.in-toto+json`.

`subject` names the **tool artifact** that was invoked, not the invocation
itself, so the statement composes with provenance for the same artifact.

### 2.1 Subject binding when the decision came from CI

A runtime decision binds the tool artifact. A decision taken during CI — a gate
that approved a test run, a policy denial on a build step — has a second thing
worth binding: the source tree the decision was made about.

Binding a commit SHA alone is not enough. A rebase or a squash yields a new
commit whose tree is byte-identical, so a verifier that pins the commit rejects a
statement that should still hold, and the operator is pushed towards re-running
the work rather than re-checking the same tree.

The draft therefore permits a second `subject` entry naming the source tree:

```json
{ "name": "git+https://github.com/org/repo", "digest": { "gitTree": "<tree hash>" } }
```

`DigestSet` is open-ended, and `gitTree` is this draft's proposal rather than an
established key (open question 5). A verifier MUST treat the artifact digest as
the binding one, and MUST reject a statement whose tree digest is missing when
the profile requires it.

## 3. Predicate schema

```json
{
  "invocation": {
    "id": "<string, unique per call>",
    "tool": "<string, e.g. write_file>",
    "argumentsDigest": { "sha256": "<digest of canonical argument bytes>" },
    "capability": "<string, identifier of the capability presented>"
  },
  "principal": {
    "id": "<URI or DID of the acting agent>",
    "keyId": "<identifier of the key that signed the request>"
  },
  "authority": {
    "mandate": {
      "id": "<string>",
      "digest": { "sha256": "<digest of the mandate document>" }
    }
  },
  "decision": {
    "verdict": "allow | deny | abstain",
    "decisionId": "<string>",
    "decidedAt": "<RFC 3339 timestamp>",
    "policy": {
      "id": "<string>",
      "digest": { "sha256": "<digest of the policy applied>" }
    }
  },
  "evidence": {
    "merkleRoot": "sha256:<hex>",
    "leafCount": "<integer>",
    "receipt": { "sha256": "<digest of the NTI receipt document>" }
  }
}
```

`verdict` is the only field that changes the meaning of the statement, and it
has exactly three values. `abstain` is not an error: it is the answer when the
authority cannot be established, and a verifier that treats it as `allow` is
wrong.

## 4. Mapping from an NTI receipt

NTI signs one receipt per decision (schema `nti.receipt.pq/4`; `/3` receipts map
the same way, with the decision taken from `decision.verdict`). The mapping is
field-for-field; nothing is recomputed.

| NTI receipt | Predicate field |
| --- | --- |
| `correlation_id` | `invocation.id` |
| `action_ref` | `invocation.argumentsDigest` |
| `decision.decision_id` | `decision.decisionId` |
| `decision.verdict` | `decision.verdict` |
| `decision.policy` | `decision.policy` |
| `merkle_root` | `evidence.merkleRoot` |
| `leaves` (count) | `evidence.leafCount` |
| whole receipt | `evidence.receipt.digest` |
| `signature`, `key_id` | DSSE envelope `signatures[]` |

The receipt's own signature is the statement's signature: the predicate is not
re-signed separately.

## 5. Worked example

```json
{
  "_type": "https://in-toto.io/Statement/v1",
  "subject": [
    { "name": "mcp-server-filesystem", "digest": { "sha256": "9f2c…" } }
  ],
  "predicateType": "https://in-toto.io/attestation/agent-tool-call/v0.1",
  "predicate": {
    "invocation": {
      "id": "corr_01JQ8Z…",
      "tool": "write_file",
      "argumentsDigest": { "sha256": "1a77…" },
      "capability": "cap_7f3c"
    },
    "principal": {
      "id": "did:webvh:QmYy…:agents.example",
      "keyId": "ml-dsa-87-1"
    },
    "authority": {
      "mandate": { "id": "mnd_204", "digest": { "sha256": "4c1e…" } }
    },
    "decision": {
      "verdict": "deny",
      "decisionId": "dec_01JQ8Z…",
      "decidedAt": "2026-11-30T14:54:00Z",
      "policy": { "id": "filesystem-readonly", "digest": { "sha256": "be03…" } }
    },
    "evidence": {
      "merkleRoot": "sha256:7d0c…",
      "leafCount": 4,
      "receipt": { "sha256": "55a1…" }
    }
  }
}
```

Digests above are truncated for readability.

## 6. What a verifier checks

1. DSSE envelope signature, against a pinned public key for `principal.keyId`.
2. `subject` matches the tool artifact actually deployed.
3. `decision.policy.digest` matches a policy the verifier trusts.
4. `authority.mandate.digest` matches a mandate the verifier has seen, and the
   mandate names `principal.id`.
5. `decision.verdict` is `allow`. A `deny` statement is evidence of correct
   refusal, not evidence of a successful call — a verifier must not accept it
   as proof that the call happened.

Step 5 is the one implementers get wrong. A receipt proves a decision, not an
effect.

A producer MUST emit a statement for a `deny` and for an `abstain`, not only for a
permitted call. A transcript that records what an agent was allowed to do, but not
what it was refused, cannot show that the gate enforced anything — which is the
case a session log is usually offered as evidence for.

## 7. Open questions for the maintainers

These are the questions this draft does not answer, and should not answer alone:

1. **New predicate or an extension of `runtime-trace`?** The two describe
   different things, but a maintainer may prefer one URI with a `kind` field.
2. **Subject choice.** Naming the tool artifact lets the statement compose with
   provenance, but makes the statement about the artifact rather than the call.
   Is a per-call statement with no subject acceptable in the framework?
3. **Signature algorithms.** DSSE does not fix one, but current in-toto tooling
   verifies ECDSA and Ed25519. ML-DSA-87 envelopes need a verifier that knows
   the algorithm; is a `keyid` convention the right way to carry that?
4. **Naming.** `agent-tool-call`, `agent-action`, or `agent-authorization`.
5. **Digest key for a source tree.** `gitCommit` is used in practice; a tree
   digest has no agreed key. Should the profile define `gitTree`, or should the
   subject name a tree object by URI and leave the digest to the profile?

## 8. Status in this project

The receipt format is implemented and tested in `ube-foundation` (ML-DSA-87,
Merkle-chained, verifiable offline). The DSSE wrapping and the predicate
emission are **not yet implemented**; this document is the proposal that has to
be agreed before that work is worth doing.

Anchoring the format in in-toto is worth more than a private format with more
features: it means an enterprise that already runs `cosign` and SLSA can verify
what its agents did without adopting a new product.
