"""The producer side of the HTTPS exchange.

A producer posts a bundle and gets back a report. Two things it must not do:

    treat a 200 as acceptance      the verdict is in the body, and it can be FAIL
    trust any certificate          the CA is pinned, because in these deployments
                                   the receiver is known before it is reachable

Pinning is the honest default here. A public CA would mean trusting a third party
to vouch for the receiver's identity, which is a decision an operator makes
deliberately, not something a demonstration should assume.
"""

from __future__ import annotations

import json
import ssl
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from . import transport


class TransportError(RuntimeError):
    """The exchange did not complete. Not a verdict, and not evidence of anything."""


class EvidenceClient:
    def __init__(self, base_url: str, *, ca_file: str | Path | None = None,
                 timeout: float = 30.0, insecure: bool = False,
                 cert_file: str | Path | None = None,
                 key_file: str | Path | None = None):
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.insecure = insecure
        if insecure:
            self.context = ssl._create_unverified_context()
        elif ca_file is not None:
            self.context = ssl.create_default_context(cafile=str(ca_file))
        else:
            self.context = ssl.create_default_context()
        if cert_file is not None:
            # Mutual TLS: present a certificate, and fail loudly rather than
            # silently connecting without one if the receiver asks for it.
            self.context.load_cert_chain(
                certfile=str(cert_file), keyfile=str(key_file) if key_file else None
            )
        if self.base_url.startswith("https://") and not insecure and ca_file is None:
            raise TransportError(
                "an https client needs a CA file; pass ca_file=<receiver.crt>, or insecure=True "
                "if you have decided to accept any certificate"
            )

    def _request(self, method: str, path: str, payload: dict | None = None) -> dict:
        url = f"{self.base_url}{path}"
        body = json.dumps(payload).encode("utf-8") if payload is not None else None
        request = urllib.request.Request(
            url,
            data=body,
            method=method,
            headers={"Content-Type": "application/json"} if body else {},
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout, context=self.context) as response:
                return json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", "replace")
            raise TransportError(f"{method} {url} returned {exc.code}: {detail}") from exc
        except (urllib.error.URLError, TimeoutError, ssl.SSLError) as exc:
            raise TransportError(f"{method} {url} failed: {exc}") from exc

    def get_log(self, after: int = 0, limit: int = 500) -> dict:
        return self._request("GET", f"/v1/log?after={int(after)}&limit={int(limit)}")

    def post_log(self, entries: list[dict]) -> dict:
        return self._request("POST", "/v1/log", {"entries": entries})

    def health(self) -> dict:
        return self._request("GET", "/v1/health")

    def submit(self, bundle: transport.Bundle) -> dict:
        return self._request("POST", "/v1/evidence", bundle.as_dict())

    def submit_document(self, document: Any) -> dict:
        return self._request("POST", "/v1/evidence", document)

    def report(self, bundle_id: str) -> dict:
        return self._request("GET", f"/v1/reports/{bundle_id}")
