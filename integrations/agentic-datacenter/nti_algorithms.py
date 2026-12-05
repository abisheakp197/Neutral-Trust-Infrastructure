"""Signature algorithms a receipt may name, and the code that checks each one.

A receipt is an envelope. The fields it commits to — correlation, leaves, root,
decision, diagnostics — do not depend on how it was signed. `signature.alg`
names the algorithm, and this module is the only place that maps a name to a
signer or a verifier. Adding an algorithm is an entry here, not an edit to the
receipt code.

Implemented: ML-DSA-87 (FIPS 204, the engine's identity key) and Ed25519
(RFC 8032). Registered but not implemented: ML-DSA-65, SM2-SM3 and ES256. A
receipt naming one of those is refused, never half-checked.

`status` is part of the registry on purpose. "The format knows this name and
this build is behind" and "this receipt is not ours" are different failures, and
a reader acting on a refusal needs to tell them apart.
"""

from __future__ import annotations

from dataclasses import dataclass

DEFAULT = "ML-DSA-87"


@dataclass(frozen=True)
class Algorithm:
    """One signature algorithm, named the way a receipt names it."""

    name: str
    oid: str
    family: str
    public_key_bytes: int
    signature_bytes: int
    status: str

    @property
    def implemented(self) -> bool:
        return self.status == "implemented"


REGISTRY: dict[str, Algorithm] = {
    "ML-DSA-87": Algorithm("ML-DSA-87", "2.16.840.1.101.3.4.3.19", "post-quantum", 2592, 4627, "implemented"),
    "ML-DSA-65": Algorithm("ML-DSA-65", "2.16.840.1.101.3.4.3.18", "post-quantum", 1952, 3309, "registered"),
    "Ed25519": Algorithm("Ed25519", "1.3.101.112", "classical", 32, 64, "implemented"),
    "SM2-SM3": Algorithm("SM2-SM3", "1.2.156.10197.1.301", "national", 64, 64, "registered"),
    "ES256": Algorithm("ES256", "1.2.840.10045.4.3.2", "classical", 64, 64, "registered"),
}

# Names that appear in the wild. The Rust core answers to both "Dilithium5" and
# "ML-DSA-87" for the same key, so a receipt from either must verify here.
ALIASES = {
    "dilithium5": "ML-DSA-87",
    "dilithium-5": "ML-DSA-87",
    "mldsa87": "ML-DSA-87",
    "ml-dsa-87": "ML-DSA-87",
    "ed25519": "Ed25519",
    "eddsa": "Ed25519",
    "sm2": "SM2-SM3",
    "sm2-sm3": "SM2-SM3",
    "gm/t 0003": "SM2-SM3",
    "p-256": "ES256",
    "prime256v1": "ES256",
    "es256": "ES256",
}


class UnknownAlgorithm(ValueError):
    """The receipt names an algorithm this format does not define."""


class AlgorithmUnavailable(ValueError):
    """The format defines the algorithm; this build cannot check it."""


def resolve(name: str | None) -> Algorithm:
    """Canonical algorithm for a name, or raise UnknownAlgorithm."""
    if not isinstance(name, str) or not name.strip():
        raise UnknownAlgorithm(f"signature names no algorithm ({name!r})")
    key = ALIASES.get(name.strip().lower(), name.strip())
    algorithm = REGISTRY.get(key)
    if algorithm is None:
        known = ", ".join(sorted(REGISTRY))
        raise UnknownAlgorithm(f"unknown signature algorithm {name!r}; this format defines {known}")
    return algorithm


def require(algorithm: Algorithm) -> Algorithm:
    if not algorithm.implemented:
        raise AlgorithmUnavailable(
            f"{algorithm.name} is registered but this build cannot verify it; "
            "a receipt naming it is refused rather than half-checked"
        )
    return algorithm


def registry() -> list[dict]:
    """The registry as data, for a spec table or a conformance vector."""
    return [
        {
            "name": a.name,
            "oid": a.oid,
            "family": a.family,
            "public_key_bytes": a.public_key_bytes,
            "signature_bytes": a.signature_bytes,
            "status": a.status,
        }
        for a in sorted(REGISTRY.values(), key=lambda a: a.name)
    ]


def key_id(public_key: bytes) -> str:
    """The identifier a receipt carries for a key: sha256 of the public bytes."""
    import hashlib

    return "sha256:" + hashlib.sha256(public_key).hexdigest()


class PqcSigner:
    """ML-DSA-87 signer over `ube_foundation.PqcKeyPair`."""

    algorithm = "ML-DSA-87"

    def __init__(self, key_pair) -> None:
        self._key = key_pair

    def key_id(self) -> str:
        return key_id(bytes.fromhex(self._key.public_key_hex()))

    def sign(self, message: bytes) -> str:
        return self._key.sign(message)


class Ed25519Signer:
    """Ed25519 signer over `ube_foundation.Ed25519KeyPair` or a 32-byte seed."""

    algorithm = "Ed25519"

    def __init__(self, key) -> None:
        if hasattr(key, "public_key_bytes") and hasattr(key, "sign"):
            self._key = key
            self._public = bytes(key.public_key_bytes())
        else:
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

            self._key = Ed25519PrivateKey.from_private_bytes(bytes(key))
            self._public = self._key.public_key().public_bytes_raw()

    def key_id(self) -> str:
        return key_id(self._public)

    def sign(self, message: bytes) -> str:
        return bytes(self._key.sign(message)).hex()


class PqcVerifier:
    """Adapter that gives `ube_foundation.PqcVerifier` the receipt interface."""

    algorithm = "ML-DSA-87"

    def __init__(self, verifier) -> None:
        self._verifier = verifier

    def key_id(self) -> str:
        return self._verifier.key_id()

    def verify(self, message: bytes, signature_hex: str) -> bool:
        return bool(self._verifier.verify(message, signature_hex))


class Ed25519Verifier:
    """Ed25519 verifier over the raw 32-byte public key."""

    algorithm = "Ed25519"

    def __init__(self, public_key: bytes) -> None:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

        self._InvalidSignature = InvalidSignature
        self._public = bytes(public_key)
        self._key = Ed25519PublicKey.from_public_bytes(self._public)

    def key_id(self) -> str:
        return key_id(self._public)

    def verify(self, message: bytes, signature_hex: str) -> bool:
        try:
            self._key.verify(bytes.fromhex(signature_hex), message)
        except (self._InvalidSignature, ValueError):
            return False
        return True


def signer(key, algorithm: str | None = None):
    """Wrap a key pair so the receipt code never names an algorithm itself."""
    if hasattr(key, "algorithm") and hasattr(key, "key_id") and hasattr(key, "sign"):
        return key
    resolved = resolve(algorithm or DEFAULT)
    require(resolved)
    if resolved.name == "ML-DSA-87":
        return PqcSigner(key)
    if resolved.name == "Ed25519":
        return Ed25519Signer(key)
    raise AlgorithmUnavailable(f"no signer for {resolved.name}")


def verifier(algorithm: str | None, key) -> object:
    """Build a verifier for `algorithm` from a hex string or raw public bytes."""
    resolved = require(resolve(algorithm or DEFAULT))
    if resolved.name == "ML-DSA-87":
        import ube_foundation

        if isinstance(key, (bytes, bytearray)):
            key = bytes(key).hex()
        return PqcVerifier(ube_foundation.PqcVerifier.from_public_key_hex(key))
    if resolved.name == "Ed25519":
        if isinstance(key, str):
            key = bytes.fromhex(key)
        return Ed25519Verifier(key)
    raise AlgorithmUnavailable(f"no verifier for {resolved.name}")


def adapt(candidate) -> object:
    """Accept our verifiers and a bare `ube_foundation.PqcVerifier` alike."""
    if hasattr(candidate, "algorithm") and hasattr(candidate, "key_id") and hasattr(candidate, "verify"):
        return candidate
    if hasattr(candidate, "key_id") and hasattr(candidate, "verify"):
        return PqcVerifier(candidate)
    raise TypeError("verifier must expose key_id() and verify(message, signature_hex)")
