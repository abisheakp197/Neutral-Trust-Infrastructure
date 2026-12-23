"""Bearer tokens from an OIDC provider, checked without a JWT library.

The HTTP transport has to know who is calling before it lets a tool call through,
and it has to be able to say so in the receipt. That means validating a signed
JWT against the provider's published keys, and refusing everything it cannot
check.

What is refused, and why:

* `alg: none` — a token that names no algorithm is a token nobody signed.
* `HS*` — a symmetric algorithm checked against a published RSA key is the
  classic key-confusion bypass, so symmetric algorithms are never accepted here.
* an algorithm outside the configured list, even if the key would verify it.
* a `kid` that is not in the provider's key set, after one refresh.
* a token whose `iss`, `aud`, `exp` or `nbf` does not match this deployment.

RS256/384/512 are implemented with integer modular exponentiation from the
`n`/`e` in the JWKS, so the proxy keeps its stdlib-only footprint. ES256 is
available only when `cryptography` is installed, and says so instead of guessing.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

from .jsonstrict import DuplicateKeyError, loads_strict

MAX_TOKEN_BYTES = 8192
RSA_ALGS = {"RS256": "sha256", "RS384": "sha384", "RS512": "sha512"}
DIGEST_INFO = {
    "sha256": bytes.fromhex("3031300d060960864801650304020105000420"),
    "sha384": bytes.fromhex("3041300d060960864801650304020205000430"),
    "sha512": bytes.fromhex("3051300d060960864801650304020305000440"),
}


class OidcError(Exception):
    pass


def b64url_decode(value: str) -> bytes:
    padding = "=" * (-len(value) % 4)
    try:
        return base64.urlsafe_b64decode(value + padding)
    except Exception as exc:
        raise OidcError(f"not base64url: {exc}") from exc


def _int_from_b64url(value: str) -> int:
    return int.from_bytes(b64url_decode(value), "big")


def _rsa_check(key: dict, signing_input: bytes, signature: bytes, algorithm: str) -> bool:
    if "n" not in key or "e" not in key:
        raise OidcError("RSA key without n/e")
    modulus = _int_from_b64url(key["n"])
    exponent = _int_from_b64url(key["e"])
    size = (modulus.bit_length() + 7) // 8
    if len(signature) != size:
        return False
    digest = hashlib.new(RSA_ALGS[algorithm], signing_input).digest()
    digest_info = DIGEST_INFO[RSA_ALGS[algorithm]] + digest
    if size < len(digest_info) + 11:
        return False
    expected = b"\x00\x01" + b"\xff" * (size - len(digest_info) - 3) + b"\x00" + digest_info
    message = pow(int.from_bytes(signature, "big"), exponent, modulus).to_bytes(size, "big")
    return hmac.compare_digest(message, expected)


def _ecdsa_check(key: dict, signing_input: bytes, signature: bytes) -> bool:
    try:
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
    except ImportError as exc:
        raise OidcError("ES256 needs the cryptography package installed") from exc
    curve = ec.SECP256R1()
    x = _int_from_b64url(key["x"])
    y = _int_from_b64url(key["y"])
    public = ec.EllipticCurvePublicNumbers(x, y, curve).public_key()
    if len(signature) != 64:
        return False
    r = int.from_bytes(signature[:32], "big")
    s = int.from_bytes(signature[32:], "big")
    try:
        public.verify(encode_dss_signature(r, s), signing_input, ec.ECDSA(hashes.SHA256()))
        return True
    except Exception:
        return False


class OidcVerifier:
    def __init__(
        self,
        issuer: str,
        jwks_source: str,
        audience: str | None = None,
        algs=("RS256",),
        skew: int = 60,
        allow_insecure: bool = False,
        cache_ttl: int = 300,
        timeout: float = 5.0,
    ) -> None:
        if not issuer:
            raise OidcError("issuer is required")
        if not jwks_source:
            raise OidcError("jwks source is required")
        if not allow_insecure and jwks_source.startswith("http://"):
            raise OidcError("JWKS over plain http is refused; use https or NTI_OIDC_ALLOW_INSECURE=1")
        self.issuer = issuer
        self.jwks_source = jwks_source
        self.audience = audience
        self.algs = tuple(algs)
        for alg in self.algs:
            if alg not in RSA_ALGS and alg != "ES256":
                raise OidcError(f"algorithm {alg} is not supported; use RS256/384/512 or ES256")
        self.skew = skew
        self.cache_ttl = cache_ttl
        self.timeout = timeout
        self._keys: dict[str, dict] = {}
        self._fetched_at = 0.0
        self._lock = threading.Lock()

    def _fetch(self) -> None:
        if self.jwks_source.startswith(("http://", "https://")):
            try:
                with urllib.request.urlopen(self.jwks_source, timeout=self.timeout) as response:
                    body = response.read(1 << 20)
            except urllib.error.URLError as exc:
                raise OidcError(f"cannot fetch JWKS: {exc}") from exc
        else:
            try:
                with open(self.jwks_source, encoding="utf-8") as handle:
                    body = handle.read(1 << 20).encode("utf-8")
            except OSError as exc:
                raise OidcError(f"cannot read JWKS {self.jwks_source}: {exc}") from exc
        try:
            document = loads_strict(body.decode("utf-8"))
        except DuplicateKeyError as exc:
            raise OidcError(f"JWKS {exc}") from exc
        except ValueError as exc:
            raise OidcError(f"JWKS is not JSON: {exc}") from exc
        keys = document.get("keys") if isinstance(document, dict) else None
        if not isinstance(keys, list):
            raise OidcError("JWKS has no keys array")
        fresh = {}
        for key in keys:
            if not isinstance(key, dict) or not isinstance(key.get("kid"), str):
                continue
            if key.get("use") not in (None, "sig"):
                continue
            ops = key.get("key_ops")
            if isinstance(ops, list) and "verify" not in ops:
                continue
            fresh[key["kid"]] = key
        if not fresh:
            raise OidcError("JWKS has no usable signing keys")
        self._keys = fresh
        self._fetched_at = time.time()

    def _key(self, kid: str) -> dict:
        with self._lock:
            stale = (time.time() - self._fetched_at) > self.cache_ttl
            if stale or not self._keys:
                self._fetch()
            if kid not in self._keys:
                self._fetch()
            key = self._keys.get(kid)
        if key is None:
            raise OidcError(f"kid {kid!r} is not in the provider's key set")
        return key

    def check(self, token: str) -> dict:
        """Return the claims, or raise OidcError. Never returns a partial answer."""
        if not isinstance(token, str) or not token:
            raise OidcError("empty token")
        if len(token.encode("utf-8")) > MAX_TOKEN_BYTES:
            raise OidcError("token is too large")
        parts = token.split(".")
        if len(parts) != 3:
            raise OidcError("token does not have three segments")
        header_bytes = b64url_decode(parts[0])
        try:
            header = loads_strict(header_bytes.decode("utf-8"))
        except DuplicateKeyError as exc:
            raise OidcError(f"token header {exc}") from exc
        except ValueError as exc:
            raise OidcError(f"token header is not JSON: {exc}") from exc
        if not isinstance(header, dict):
            raise OidcError("token header is not an object")
        alg = header.get("alg")
        if alg is None or alg == "none":
            raise OidcError("token names no algorithm")
        if str(alg).upper().startswith("HS"):
            raise OidcError("symmetric algorithms are not accepted")
        if alg not in self.algs:
            raise OidcError(f"algorithm {alg} is not in the accepted set {list(self.algs)}")
        kid = header.get("kid")
        if not isinstance(kid, str) or not kid:
            raise OidcError("token header has no kid")
        key = self._key(kid)
        signing_input = f"{parts[0]}.{parts[1]}".encode("ascii")
        signature = b64url_decode(parts[2])
        if alg == "ES256":
            if not _ecdsa_check(key, signing_input, signature):
                raise OidcError("signature does not verify")
        else:
            if not _rsa_check(key, signing_input, signature, alg):
                raise OidcError("signature does not verify")

        try:
            claims = loads_strict(b64url_decode(parts[1]).decode("utf-8"))
        except DuplicateKeyError as exc:
            raise OidcError(f"token payload {exc}") from exc
        except ValueError as exc:
            raise OidcError(f"token payload is not JSON: {exc}") from exc
        if not isinstance(claims, dict):
            raise OidcError("token payload is not an object")

        if claims.get("iss") != self.issuer:
            raise OidcError(f"iss {claims.get('iss')!r} is not {self.issuer!r}")
        if self.audience is not None:
            audience = claims.get("aud")
            audiences = audience if isinstance(audience, list) else [audience]
            if self.audience not in audiences:
                raise OidcError(f"aud {audience!r} does not contain {self.audience!r}")
        now = time.time()
        expiry = claims.get("exp")
        if not isinstance(expiry, (int, float)) or isinstance(expiry, bool):
            raise OidcError("exp is missing: a token without an expiry never stops working")
        if now - self.skew >= expiry:
            raise OidcError("token is expired")
        not_before = claims.get("nbf")
        if isinstance(not_before, (int, float)) and not isinstance(not_before, bool):
            if now + self.skew < not_before:
                raise OidcError("token is not valid yet")
        issued = claims.get("iat")
        if isinstance(issued, (int, float)) and not isinstance(issued, bool):
            if issued - self.skew > now:
                raise OidcError("iat is in the future")
        subject = claims.get("sub")
        if not isinstance(subject, str) or not subject:
            raise OidcError("sub is missing")
        return claims


class NullVerifier:
    """No OIDC configured. Only reachable when the operator asked for it."""

    def check(self, token: str) -> dict:
        if not token:
            raise OidcError("anonymous mode requires a bearer token")
        return {"sub": token, "iss": "anonymous", "exp": time.time() + 1}
