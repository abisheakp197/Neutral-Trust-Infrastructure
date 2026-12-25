"""Fetch an authority-state statement from an HTTP(S) endpoint.

This module is only the transport. The fetched bytes are still parsed and
signature-checked by ``authorization.load_authority_state_document``; a
successful fetch is not evidence by itself. Keeping the network call separate
makes that boundary explicit and gives the CLI one place to report a lookup
failure as an evidence gap rather than a malformed invocation.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from typing import Final

DEFAULT_TIMEOUT_SECONDS: Final = 5.0
DEFAULT_MAX_BYTES: Final = 1_048_576


class AuthorityStateLookupError(Exception):
    """A live authority-state endpoint could not provide a usable document."""


class InvalidAuthorityStateURL(ValueError):
    """The caller supplied a URL this verifier will not fetch."""


def fetch_authority_state(
    url: str,
    *,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    max_bytes: int = DEFAULT_MAX_BYTES,
) -> dict:
    """Fetch and decode one JSON object from *url*.

    Only HTTP(S) is accepted. Userinfo in the URL is refused so a credential is
    not accidentally placed in a URL that the verifier will echo or log. The
    response is capped before decoding because an authority-state statement is
    small, and a verifier should not allocate an unbounded body for a caller's
    endpoint.
    """
    if not isinstance(url, str) or not url:
        raise InvalidAuthorityStateURL("authority-state URL is empty")
    try:
        parsed = urllib.parse.urlsplit(url)
    except ValueError as exc:
        raise InvalidAuthorityStateURL(f"authority-state URL is not valid: {exc}") from exc
    if parsed.scheme not in ("http", "https"):
        raise InvalidAuthorityStateURL(
            f"authority-state URL must use http or https, not {parsed.scheme or 'no scheme'!r}"
        )
    if not parsed.netloc:
        raise InvalidAuthorityStateURL("authority-state URL has no host")
    if parsed.username is not None or parsed.password is not None:
        raise InvalidAuthorityStateURL("authority-state URL must not carry userinfo credentials")
    if timeout <= 0:
        raise InvalidAuthorityStateURL("authority-state timeout must be greater than zero")
    if max_bytes <= 0:
        raise InvalidAuthorityStateURL("authority-state size limit must be greater than zero")

    request = urllib.request.Request(
        url,
        headers={"Accept": "application/json", "User-Agent": "nti-conformance-authority-state/1"},
        method="GET",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            status = getattr(response, "status", 200)
            if not 200 <= status < 300:
                raise AuthorityStateLookupError(f"authority-state endpoint returned HTTP {status}")
            final_url = urllib.parse.urlsplit(response.geturl())
            if final_url.scheme not in ("http", "https"):
                raise AuthorityStateLookupError(
                    f"authority-state endpoint redirected to unsupported scheme {final_url.scheme!r}"
                )
            declared = response.headers.get("Content-Length")
            if declared is not None:
                try:
                    declared_length = int(declared)
                except ValueError as exc:
                    raise AuthorityStateLookupError(
                        f"authority-state endpoint sent an invalid Content-Length {declared!r}"
                    ) from exc
                if declared_length > max_bytes:
                    raise AuthorityStateLookupError(
                        f"authority-state endpoint declared {declared_length} bytes, limit is {max_bytes}"
                    )
            body = response.read(max_bytes + 1)
    except urllib.error.HTTPError as exc:
        raise AuthorityStateLookupError(f"authority-state endpoint returned HTTP {exc.code}") from exc
    except urllib.error.URLError as exc:
        raise AuthorityStateLookupError(f"authority-state endpoint is unreachable: {exc.reason}") from exc
    except TimeoutError as exc:
        raise AuthorityStateLookupError("authority-state endpoint timed out") from exc
    if len(body) > max_bytes:
        raise AuthorityStateLookupError(
            f"authority-state response is larger than the {max_bytes}-byte limit"
        )
    try:
        document = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise AuthorityStateLookupError(f"authority-state response is not UTF-8 JSON: {exc}") from exc
    if not isinstance(document, dict):
        raise AuthorityStateLookupError("authority-state response is not a JSON object")
    return document
