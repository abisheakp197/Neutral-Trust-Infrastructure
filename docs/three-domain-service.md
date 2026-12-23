# The exchange service

`nti_domain.service` accepts evidence over HTTPS and answers with the same report
the command line produces. `nti_domain.client` is the producer side.

## 1. What it is for

The file transport answers "can these two parties agree on a format". A service
answers the next question: what happens when the receiver is a process that other
processes can reach, and what does it have to remember between requests.

Three things have to be remembered, and none of them may live with the producer:

| Remembered | Why | Where |
|---|---|---|
| receipts already acted on | a replay is a second delivery of one job | `seen_receipts` |
| authorisations already consumed | an approval is for one step | `used_authorizations` |
| requests already served | a repeated request is one job | `served_requests` |
| verdicts already issued | an auditor asks later | `reports` |

## 2. Endpoints

| Method | Path | Meaning |
|---|---|---|
| `GET` | `/v1/health` | schema, domain, policy id, verdict counts |
| `POST` | `/v1/evidence` | a bundle; returns a report |
| `GET` | `/v1/reports/{bundle_id}` | the stored report for a bundle |
| `GET` | `/v1/reports?receipt_id=...` | every report about one receipt |

### 2.1 The status code is about the transport

A `FAIL` verdict is a successful adjudication. It returns `200` with
`"final_verdict": "FAIL"` in the body. The service returns `4xx` only when it
could not adjudicate at all:

| Code | Meaning |
|---|---|
| `400` | the body is not JSON, is too large, or is not a well-formed bundle |
| `404` | no such route, or no report for that bundle |

A producer that treats `200` as acceptance has misunderstood the protocol, and the
client makes that hard: `submit()` returns the body, and the body carries the
verdict.

### 2.2 Two kinds of repetition, kept apart

* **The same bundle again** is idempotent. The stored report comes back with
  `"duplicate": true`, nothing is adjudicated twice, and no second authorisation is
  consumed.
* **The same receipt in a different bundle** is a replay. It is adjudicated, and
  the receiver's own memory fails it at the `replay` layer.

The bundle id is a digest of the receipt and its attachments, so these two cases
are distinguishable without a registry.

## 3. TLS

```python
certificate, key_file = service.make_self_signed_certificate("run/tls")
server = service.EvidenceServer(("127.0.0.1", 0), svc, certfile=certificate, keyfile=key_file)
client = client.EvidenceClient(server.url, ca_file=certificate)
```

The certificate is self-signed. That is not the same as publicly trusted, and this
document will not pretend otherwise:

* The client pins the receiver's certificate as its CA. Trust arrives by delivery,
  which is right when the parties already know each other and wrong otherwise.
* The certificate names `localhost`, `127.0.0.1` and the configured host, because a
  client that connects by address needs the address in the certificate. Without
  that, verification fails with an IP mismatch, which is the correct behaviour and
  an easy afternoon to lose.
* An `https://` client with no CA file refuses to construct. `insecure=True`
  exists, is named after what it does, and is not the default.

What is not here: mutual TLS, client certificates, OCSP, HSTS, rate limiting.

## 4. The receiver's policy file

```json
{
  "schema": "nti.receiver.policy/1",
  "policy_id": "org-beta-2026-12",
  "domain": "org-to-org",
  "trust_store": { "...": "the accepted issuers and their keys" },
  "required_evidence": ["contract", "observation"],
  "replay_policy": "reject",
  "authorization": {
    "signers": [{ "...": "the people who may approve a step" }],
    "principal": "org:alpha:gate",
    "contract_id": "contract:x",
    "arguments": { "order_id": "ORD-1", "units": 2400 },
    "now_ms": 1766400000000
  }
}
```

`required_evidence` is checked against the bundle's attachments and reported as its
own layer. A missing attachment is `INCONCLUSIVE`, not `FAIL`: nothing was
contradicted, something was absent.

## 5. State, and the insert as the check

`nti_domain.state` is SQLite with four tables and no ORM. The concurrency property
that matters is that consumption and idempotency are single statements:

```sql
INSERT INTO used_authorizations (authorization_id, receipt_id, used_at)
VALUES (?, ?, ?) ON CONFLICT(authorization_id) DO NOTHING
```

`rowcount == 1` means this caller consumed it. Two threads racing on the same
authorisation both run the statement and exactly one gets `True`. A
check-then-insert would have a window between the two; this does not.

WAL mode and one connection behind a lock, because the server is threaded and
SQLite's default mode refuses cross-thread use.

## 6. What it does not do

* **It is not distributed.** Two receivers with two databases each accept the same
  receipt once. Closing that needs a shared, ordered log.
* **It does not settle anything.** `MATCHED` is a statement about evidence.
* **It does not keep the private keys safe.** They are files with mode 0600, and
  `FileKeyProvider` refuses anything wider. An HSM or KMS behind the same two
  methods would be the real answer.
* **It does not authenticate the producer.** The service authenticates itself to
  the producer, not the reverse. The evidence carries its own signatures, which is
  a different and stronger claim, but it is not the same claim.
