"""Keys that are not in this process, and what each of the two options really is.

`keys.py` says an HSM or KMS provider would drop into the same two methods, and
does not implement one. This module implements two, and is careful about which
claim belongs to which:

    Pkcs11KeyProvider   the key lives in a PKCS#11 token and never leaves it.
                        Signing happens inside the token; the private key is
                        marked non-extractable and the token refuses to hand it
                        over. Tested against SoftHSM 2.6.1, which is a software
                        token: the mechanism is the hardware one, the storage is
                        a file on disk. That matters, and it is stated rather
                        than glossed.

    RemoteSignerProvider  the key lives in another process, reached over a unix
                        socket, which returns signatures and nothing else. This
                        is key isolation, not a hardware boundary, and it is the
                        only option here that can hold an ML-DSA-87 key today,
                        because no token in this build offers ML-DSA.

Both are providers in the sense `keys.py` defines: `public_key_hex(key_id)` and
`sign(key_id, message)`. `provider_signer` adapts either one to the signer
interface the receipt builder expects, so no caller has to know which is in use.

Neither of these makes a compromised host safe. A token or a signing service
raises the cost of stealing a key; it does not remove the need to trust the
machine that asks for signatures.
"""

from __future__ import annotations

import json
import os
import socket
import socketserver
from pathlib import Path
from typing import Any, Mapping

from .keys import KeyError_


class TokenError(KeyError_):
    """The token could not do what was asked, and the message says which part."""


# DER SubjectPublicKeyInfo for id-Ed25519 (1.3.101.112). A token wants this in
# EC_PARAMS before it will generate an Edwards key; the OID is what makes the
# curve unambiguous to the module.
_ED25519_EC_PARAMS = bytes.fromhex("06032b6570")


def pkcs11_module(path: str | Path | None = None) -> str:
    """The PKCS#11 module to load, from the argument or PKCS11_MODULE."""
    module = path or os.environ.get("PKCS11_MODULE") or "/usr/lib/softhsm/libsofthsm2.so"
    if not Path(module).exists():
        raise TokenError(
            f"no PKCS#11 module at {module}. Set PKCS11_MODULE to your vendor's library "
            "(for example /usr/lib/softhsm/libsofthsm2.so), or pass one explicitly."
        )
    return str(module)


class Pkcs11KeyProvider:
    """Signing inside a PKCS#11 token, with the private key never exported.

    Only Ed25519 is offered. A token that implements ML-DSA would be used the
    same way once python-pkcs11 and the module agree on a mechanism name; until
    then asking for ML-DSA-87 here raises rather than silently downgrading,
    because a receipt that says ML-DSA-87 and was signed with something else is
    the exact failure this repository exists to prevent.
    """

    algorithm = "Ed25519"

    def __init__(
        self,
        *,
        module: str | Path | None = None,
        token_label: str = "nti",
        pin: str = "1234",
        key_label: str = "nti-signing",
        create: bool = False,
    ):
        try:
            import pkcs11
        except ImportError as error:  # pragma: no cover - optional dependency
            raise TokenError(
                "python-pkcs11 is not installed, so no token can be reached. "
                "Install python-pkcs11 and a module such as SoftHSM 2."
            ) from error
        self._pkcs11 = pkcs11
        self._module = pkcs11_module(module)
        self._token_label = token_label
        self._pin = pin
        self._key_label = key_label
        self._session = None
        self._token = None
        self._public_key_hex: str | None = None
        self._open(create=create)

    # -- setup ------------------------------------------------------------

    def _open(self, *, create: bool) -> None:
        pkcs11 = self._pkcs11
        try:
            library = pkcs11.lib(self._module)
            token = library.get_token(token_label=self._token_label)
        except Exception as error:
            raise TokenError(
                f"the token {self._token_label!r} is not available from {self._module}: {error}. "
                "For SoftHSM, initialise one with softhsm2-util --init-token."
            ) from error
        if "ML-DSA" in " ".join(mechanism_names(token)):
            # A future module could offer it; this branch exists so the code
            # says so instead of assuming tokens are stuck in the classical era.
            self._ml_dsa_available = True
        else:
            self._ml_dsa_available = False
        self._token = token
        try:
            self._session = token.open(user_pin=self._pin, rw=create)
        except Exception as error:
            raise TokenError(f"the token refused the session: {error}") from error
        private = self._find_private_key()
        if private is None:
            if not create:
                raise TokenError(
                    f"the token holds no key labelled {self._key_label!r}. Generate one with "
                    "create=True, which is a deliberate act: it writes to the token."
                )
            private = self._generate()
        self._public_key_hex = self._public_hex_for(private)

    def _find_private_key(self):
        pkcs11 = self._pkcs11
        try:
            return self._session.get_key(
                object_class=pkcs11.ObjectClass.PRIVATE_KEY, label=self._key_label
            )
        except Exception:
            return None

    def _generate(self):
        pkcs11 = self._pkcs11
        domain = self._session.create_domain_parameters(
            pkcs11.KeyType.EC_EDWARDS, {pkcs11.Attribute.EC_PARAMS: _ED25519_EC_PARAMS}, local=True
        )
        _, private = domain.generate_keypair(label=self._key_label, store=True)
        return private

    def _public_hex_for(self, private) -> str:
        pkcs11 = self._pkcs11
        public = self._session.get_key(
            object_class=pkcs11.ObjectClass.PUBLIC_KEY, label=self._key_label
        )
        point = bytes(public[pkcs11.Attribute.EC_POINT])
        # The token returns the DER OCTET STRING wrapper for the point; the raw
        # 32 bytes are what every other key in this repository is hashed from.
        raw = point[2:] if len(point) == 34 and point[0] == 0x04 else point
        if len(raw) != 32:
            raise TokenError(
                f"the token returned a {len(raw)}-byte public key for {self._key_label!r}; "
                "Ed25519 public keys are 32 bytes"
            )
        return raw.hex()

    # -- the provider interface -------------------------------------------

    @property
    def supported_algorithms(self) -> tuple[str, ...]:
        return ("Ed25519", "ML-DSA-87") if self._ml_dsa_available else ("Ed25519",)

    def public_key_hex(self, key_id: str) -> str:
        self._require(key_id)
        assert self._public_key_hex is not None
        return self._public_key_hex

    def sign(self, key_id: str, message: bytes, *, algorithm: str | None = None) -> bytes:
        requested = algorithm or self.algorithm
        if requested != "Ed25519":
            listed = mechanism_names(self._token)
            detail = (
                f"it reports {', '.join(listed)}"
                if listed
                else "it does not list its mechanisms through this binding"
            )
            raise TokenError(
                f"this token does not offer {requested}: {detail}. Refusing to sign, because a "
                "receipt naming an algorithm it was not signed with is worse than a failure. "
                "Use the remote signer if the key must be post-quantum."
            )
        self._require(key_id)
        pkcs11 = self._pkcs11
        private = self._find_private_key()
        if private is None:
            raise TokenError(f"the key labelled {self._key_label!r} vanished from the token")
        return bytes(private.sign(message, mechanism=pkcs11.Mechanism.EDDSA))

    def _require(self, key_id: str) -> None:
        if key_id != self._key_label:
            raise TokenError(
                f"this provider holds {self._key_label!r}, not {key_id!r}. One token key per "
                "provider keeps the mapping explicit rather than guessed."
            )

    def key_ids(self) -> tuple[str, ...]:
        return (self._key_label,)

    def close(self) -> None:
        if self._session is not None:
            self._session.close()
            self._session = None


def mechanism_names(token) -> list[str]:
    """The mechanism names a token reports, as plain strings."""
    try:
        return sorted({str(mechanism) for mechanism in token.get_mechanisms()})
    except Exception:
        return []


# -- a signing service reachable over a unix socket -----------------------


class RemoteSignerProvider:
    """Signing by another process, over a unix socket, one JSON line each way.

    Request:  {"key_id": "...", "message_hex": "..."}
    Response: {"signature_hex": "..."} or {"error": "..."}

    The private key is not part of the protocol in either direction. What this
    buys is that the process building or checking receipts never has the key in
    its memory; what it does not buy is a hardware boundary, and the name says
    so.
    """

    def __init__(self, socket_path: str | Path, *, timeout: float = 30.0,
                 algorithm: str = "ML-DSA-87"):
        self.socket_path = str(socket_path)
        self.timeout = timeout
        self.algorithm = algorithm

    def public_key_hex(self, key_id: str) -> str:
        return self._call({"key_id": key_id, "public_key": True})["public_key_hex"]

    def sign(self, key_id: str, message: bytes) -> bytes:
        answer = self._call({"key_id": key_id, "message_hex": message.hex()})
        return bytes.fromhex(answer["signature_hex"])

    def key_ids(self) -> tuple[str, ...]:
        return tuple(self._call({"key_ids": True})["key_ids"])

    def _call(self, request: Mapping[str, Any]) -> dict:
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
                connection.settimeout(self.timeout)
                connection.connect(self.socket_path)
                connection.sendall(json.dumps(dict(request)).encode("utf-8") + b"\n")
                buffer = b""
                while b"\n" not in buffer:
                    chunk = connection.recv(65536)
                    if not chunk:
                        break
                    buffer += chunk
        except OSError as error:
            raise TokenError(f"the signer at {self.socket_path} is unreachable: {error}") from error
        try:
            answer = json.loads(buffer.decode("utf-8") or "{}")
        except json.JSONDecodeError as error:
            raise TokenError(f"the signer answered with something that is not JSON: {error}") from error
        if "error" in answer:
            raise TokenError(f"the signer refused: {answer['error']}")
        return answer


class _SignerHandler(socketserver.StreamRequestHandler):
    def handle(self) -> None:
        line = self.rfile.readline()
        try:
            request = json.loads(line.decode("utf-8") or "{}")
        except json.JSONDecodeError:
            self.wfile.write(b'{"error": "request is not JSON"}\n')
            return
        answer = self.server.keys.answer(request)
        self.wfile.write(json.dumps(answer).encode("utf-8") + b"\n")


class ReferenceSigner(socketserver.UnixStreamServer):
    """A small signer service, for tests and for a worked example.

    It is not hardened: no authentication beyond the socket's own permissions,
    no rate limit, no audit log. A deployment would put those in front of it.
    What it demonstrates is the shape: a process that holds keys and answers
    only `public_key_hex`, `sign` and `key_ids`.
    """

    def __init__(self, socket_path: str | Path, keys: Mapping[str, Any], *,
                 algorithm: str = "ML-DSA-87"):
        path = Path(socket_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.exists():
            path.unlink()
        super().__init__(str(path), _SignerHandler)
        self.keys = self
        self._keys = dict(keys)
        self._algorithm = algorithm

    def answer(self, request: Mapping[str, Any]) -> dict:
        if request.get("key_ids"):
            return {"key_ids": sorted(self._keys)}
        key_id = request.get("key_id")
        key = self._keys.get(key_id)
        if key is None:
            return {"error": f"no key named {key_id!r}"}
        if request.get("public_key"):
            return {"public_key_hex": key.public_key_hex()}
        try:
            message = bytes.fromhex(str(request.get("message_hex", "")))
        except ValueError:
            return {"error": "message_hex is not hex"}
        signed = key.sign(message)
        return {"signature_hex": signed if isinstance(signed, str) else bytes(signed).hex()}

    def run_in_thread(self):
        import threading

        thread = threading.Thread(target=self.serve_forever, daemon=True)
        thread.start()
        return thread

    def stop(self) -> None:
        self.shutdown()
        self.server_close()
        try:
            Path(self.server_address).unlink()
        except OSError:
            pass


class ProviderSigner:
    """Adapt a provider to the signer interface the receipt builder expects.

    `receipts.build` wants `algorithm`, `key_id()` and `sign(message) -> hex`.
    A provider takes a key id per call, so this binds the two together and keeps
    the algorithm a property of the key rather than of the caller's hope.
    """

    def __init__(self, provider, key_id: str, algorithm: str):
        self._provider = provider
        self._key_id = key_id
        self.algorithm = algorithm

    def key_id(self) -> str:
        import hashlib

        return "sha256:" + hashlib.sha256(
            bytes.fromhex(self._provider.public_key_hex(self._key_id))
        ).hexdigest()

    def sign(self, message: bytes) -> str:
        signed = self._provider.sign(self._key_id, message)
        return signed.hex() if isinstance(signed, (bytes, bytearray)) else str(signed)


def provider_signer(provider, key_id: str, algorithm: str) -> ProviderSigner:
    return ProviderSigner(provider, key_id, algorithm)
