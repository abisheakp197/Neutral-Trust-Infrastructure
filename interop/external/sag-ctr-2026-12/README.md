# SAG-CTR / SCITT registration, 2026-12

Raw copies of the three artefacts that record one NTI evidence bundle as a registered test
case in the SAG-CTR / SCITT ledger, fetched on 2026-12-20 and stored byte-for-byte.

This directory is a record, not a claim of approval. What it establishes and what it does not
are separated below.

## Artefacts

| File | URL | Status | Content-Type | Bytes | Fetched (UTC) | SHA-256 |
| :--- | :--- | ---: | :--- | ---: | :--- | :--- |
| `label.html` | <https://softwareassuranceguardian.com/labellink/getTrustedProductLabel?ProductID=94F1F243E20E064B1A5168065CA29CF21064E0FDEA345474DD845D7617414E38&html=1> | 200 | `text/html; charset=UTF-8` | 4,409 | 2026-12-20T17:32:57Z | `91fd5d8bb7dd572e608b4221bcfe68f7984bde6092a32a1df8c0f5f87d4d738e` |
| `receipt.cose` | <https://sebbi.pro/entries/2e560b5800a3b0d29465a6c1d1df71f4d12e30eee23939809b6c059c00344e1b> | 200 | `application/cose` | 496 | 2026-12-20T17:32:57Z | `18f170a92ca44509bf3a3e3672da80fdde0ab0d7c8c6ba4af0e7240d00f03cb5` |
| `statement.cose` | <https://sebbi.pro/entries/2e560b5800a3b0d29465a6c1d1df71f4d12e30eee23939809b6c059c00344e1b/statement> | 200 | `application/cose` | 1,194 | 2026-12-20T17:32:57Z | `2e560b5800a3b0d29465a6c1d1df71f4d12e30eee23939809b6c059c00344e1b` |

All three URLs were reachable at fetch time. The label server's `Date` header was
`Sun, 20 Dec 2026 17:32:57 GMT`, matching the local fetch clock.

### TLS note

`softwareassuranceguardian.com` served its leaf certificate without the issuing intermediate,
so a default client fails with `unable to get local issuer certificate` (OpenSSL verify code
21). Verification was completed against the GoDaddy G2 intermediate named in the leaf's
`CA Issuers` extension, fetched from
<http://certificates.godaddy.com/repository/gdig2.crt> (1,236 bytes, `subject=CN=Go Daddy
Secure Certificate Authority - G2`). With that intermediate appended to the system store,
`openssl verify` returns `leaf.pem: OK` and curl reports `ssl_verify_result=0` for all three
fetches. No certificate check was disabled.

The `sebbi.pro` endpoints served a complete chain and needed no workaround.

## What the artefacts say

### Trusted Product Label (`label.html`)

| Field | Value |
| :--- | :--- |
| Label Date | 2026-12-20 |
| Product Supplier | Abisheak P. Open Agent Audit (NTI). Linux Foundation |
| Product Name | `nti-sagctr-evidence-20261219.zip` |
| Version | `nti-wimse-v2-ex01-20261219` |
| Product Category | SCITT Signed Statement |
| SAGScore | 5 |
| Trust Status | SCITT Receipt URL |
| KEVs Present | False |
| Product SBOM URL, User Manual URL, VDR URL | empty at fetch time |
| Support Status, Commercial Status | NOT SPECIFIED |

The supplier string is what the label records. It is not evidence of Linux Foundation
approval, and nothing here should be read as one.

### Signed statement (`statement.cose`)

COSE_Sign1 (CBOR tag 18), `alg` -8 (ES256), `cty` `application/json`. CWT claims:
`iss` `https://softwareassuranceguardian.com`, `sub`
`ztdnaid:94F1F243E20E064B1A5168065CA29CF21064E0FDEA345474DD845D7617414E38`, and a
confirmation key (claim 8) of type EC2 / P-256 carrying the x coordinate only.

Payload, decoded:

```json
{
  "Metadata": {
    "subjectType": "https://softwareassuranceguardian.com/object-type/SCITTSS",
    "subject": "ztdnaid:94F1F243E20E064B1A5168065CA29CF21064E0FDEA345474DD845D7617414E38",
    "RegPolicy": "ztdnaid:2A7064C066F0B0FC9CE6C12EA5657CA1C50E74103840773D82F8C8D2BD7A4491",
    "statementType": "https://softwareassuranceguardian.com/statement-type/vnd.BCG.TrustDeclaration",
    "statementVersion": "1.0"
  },
  "Statement": {
    "ObjectDNAID": "94F1F243E20E064B1A5168065CA29CF21064E0FDEA345474DD845D7617414E38",
    "EffectiveUTC": "2026-12-20T12:16:17.880874+00:00",
    "EvidenceFileHash": "5E6BCA84D7F3093A4AD9C3442BDC40E6B5E98A534060A3CEF782812EC85AD3C9",
    "EvidenceFileName": "TRUST_Q/2026-12-20_11_45_04_003096_ONLINE_2a99efd0-6bb9-4123-ac86-fecc41299c49_ntisagctrevidence20261219zip_ntiwimsev2ex0120261219.txt",
    "TrustLabelURL": "https://softwareassuranceguardian.com/labellink/getTrustedProductLabel?ProductID=94F1F243E20E064B1A5168065CA29CF21064E0FDEA345474DD845D7617414E38&html=1"
  }
}
```

`EvidenceFileHash` is the digest of the `.txt` file named in `EvidenceFileName`, a
SAG-CTR-generated evidence record. It is not the digest of the submitted zip; the two are
different artefacts and neither should be substituted for the other.

### SCITT ledger receipt (`receipt.cose`)

COSE_Sign1, `alg` -8, `kid` `15b4425a6de00846…`, `iss` `https://sebbi.pro`, `sub` the same
`ztdnaid:94F1…4E38`. Header 395 is `3` (RFC 9162 Merkle tree). The unprotected receipt
structure is `[15378, [8 hashes]]`: tree size 15,378 with an eight-element audit path.

## Cross-checks performed

| Check | Result |
| :--- | :--- |
| SHA-256 of `statement.cose` equals the entry id in the ledger URL | **Yes.** `2e560b58…344e1b` in the path is the digest of the bytes served at `/statement` |
| ProductID in the label URL equals SHA-256 of `nti-sagctr-evidence-20261219.zip` | **Yes.** `94f1f243…4e38`, computed against a local copy of the zip. The zip is not committed here, so a reader cannot repeat this from this directory alone |
| ProductID equals `ObjectDNAID` in the statement and `sub` in both COSE objects | **Yes**, same 32 bytes |
| Label page links to the ledger receipt | **No.** The page records the category "SCITT Signed Statement" and carries no `sebbi.pro` URL; the receipt URL was supplied separately |
| Statement signature verifies offline from the artefact alone | **Not established.** The object carries no y coordinate for its confirmation key, and no issuer key is published in the artefact. Verification needs a key obtained out of band |

## What this does not establish

Registration of one evidence bundle following a third-party risk assessment. It is not Linux
Foundation approval, not EU AI Act compliance or certification, not an endorsement of every
NTI claim, and not independent validation of execution reality. A label and a ledger entry
record that a statement was submitted and logged; they do not make the statement true, and
they do not transfer any judgement about the bundle's contents to the registrar.

## Open items

- SBOM produced by SAG-CTR, not yet received. The label's SBOM field is empty.
- No published issuer key for the statement, so signature verification is a manual step.
- The zip is not committed here; only its digest is recorded.

## Reproduction

```bash
curl -sSL -o gdig2.crt http://certificates.godaddy.com/repository/gdig2.crt
openssl x509 -inform DER -in gdig2.crt -out gdig2.pem
cat /etc/ssl/certs/ca-certificates.crt gdig2.pem > chain.pem
curl -sSL --cacert chain.pem -o label.html '<label URL>'
curl -sSL --cacert chain.pem -o receipt.cose '<entry URL>'
curl -sSL --cacert chain.pem -o statement.cose '<entry URL>/statement'
sha256sum label.html receipt.cose statement.cose
```

Hashes of the stored copies are in [`MANIFEST.sha256`](MANIFEST.sha256).
