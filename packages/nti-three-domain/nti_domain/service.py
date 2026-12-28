"""An HTTPS endpoint that accepts evidence and answers with a verdict.

The file transport in the demonstrations is the format; this is one way to move
it. A receiver runs this, a producer posts a bundle, and the answer is the same
report the command-line verifier produces.

Three deliberate choices:

* The HTTP status describes the transport, not the evidence. A `FAIL` verdict is
  a successful adjudication and returns 200 with `final_verdict: "FAIL"`. Only a
  request the service could not adjudicate returns 4xx.
* A bundle id is idempotent. Posting the same bundle twice returns the stored
  report; it does not adjudicate twice, and it does not consume a second
  authorisation.
* The same receipt in a *different* bundle is a replay, and the receiver's own
  memory says so. Those are different questions and the service keeps them apart.

TLS is real TLS. The certificate in the demonstrations is self-signed, which is
not the same as publicly trusted, and the client pins it as its CA.
"""

from __future__ import annotations

import json
import ssl
import tempfile
import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable
from urllib.parse import parse_qs, urlparse

from nti_conformance import reliance

from . import log, state, transport

MAX_BODY_BYTES = 8 * 1024 * 1024
SERVICE_SCHEMA = "nti.evidence.service/1"


def _now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


class ServiceError(RuntimeError):
    pass


@dataclass
class Adjudication:
    """What the service returns: a report, and whether it is a repeat."""

    bundle_id: str
    report: dict
    duplicate: bool = False

    def as_dict(self) -> dict:
        return {
            "schema": SERVICE_SCHEMA,
            "bundle_id": self.bundle_id,
            "duplicate": self.duplicate,
            "final_verdict": self.report.get("final_verdict"),
            "exit_code": self.report.get("exit_code"),
            "report": self.report,
        }


@dataclass
class Receiver:
    """A receiver's configuration, loaded from one JSON file."""

    domain: str
    trust_store: dict
    replay_policy: str = "reject"
    authorization: dict | None = None
    required_evidence: list[str] = field(default_factory=list)
    policy_id: str = ""
    # The organisation or service this decision belongs to. It is recorded in
    # every reliance decision and is required before a record may be attested.
    receiver_id: str = ""
    # A receiver may refuse classical authority even though it can check it.
    require_post_quantum: bool = False
    # Reliance governance: which instant the policy selects, and the owner,
    # condition and deadline of any HOLD. Validated by the shared reliance
    # module so the service and the reference gate read one schema.
    evaluation: dict | None = None
    hold: dict | None = None
    # Descriptive, namespaced policy metadata. It never changes a decision.
    extensions: dict | None = None

    @classmethod
    def load(cls, path: str | Path) -> "Receiver":
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
        if raw.get("schema") != "nti.receiver.policy/1":
            raise ServiceError(
                f"{path} is not an nti.receiver.policy/1 file (schema is {raw.get('schema')!r})"
            )
        missing = [name for name in ("domain", "trust_store") if name not in raw]
        if missing:
            raise ServiceError(f"{path} is missing {', '.join(missing)}")
        store = raw["trust_store"]
        if not isinstance(store, dict) or not isinstance(store.get("issuers"), list):
            raise ServiceError(
                f"{path}: trust_store must be an object with an 'issuers' list. If you copied a "
                "policy from an example, take its 'trust_store' member, not the whole file."
            )
        try:
            reliance.policy_document(raw)
        except ValueError as exc:
            raise ServiceError(f"{path}: {exc}") from exc
        return cls(
            domain=raw["domain"],
            trust_store=raw["trust_store"],
            replay_policy=raw.get("replay_policy", "reject"),
            authorization=raw.get("authorization"),
            required_evidence=list(raw.get("required_evidence") or []),
            policy_id=raw.get("policy_id", ""),
            receiver_id=raw.get("receiver_id", ""),
            require_post_quantum=bool(raw.get("require_post_quantum", False)),
            evaluation=raw.get("evaluation"),
            hold=raw.get("hold"),
            extensions=raw.get("extensions"),
        )

    def reliance_policy(self) -> dict:
        """The same policy as a document the reliance module can read."""
        policy = {
            "schema": reliance.POLICY_SCHEMA,
            "policy_id": self.policy_id,
            "domain": self.domain,
            "trust_store": self.trust_store,
            "evaluation": self.evaluation,
            "hold": self.hold,
        }
        if self.receiver_id:
            policy["receiver_id"] = self.receiver_id
        if self.extensions:
            policy["extensions"] = self.extensions
        return policy


class EvidenceService:
    """Adjudicates bundles. Transport-agnostic, so it can be tested without a socket."""

    def __init__(self, receiver: Receiver, database, *,
                 verify_bundle: Callable[[transport.Bundle, Receiver], dict] | None = None,
                 workdir: str | Path | None = None):
        self.receiver = receiver
        self.database = database
        # A shared store has no file to sit beside, so the service is told where
        # to write the receipt it is about to verify. `Database` keeps the
        # default it always had: next to its own file.
        if workdir is None:
            path = getattr(database, "path", None)
            workdir = Path(path).parent if path is not None else Path(
                tempfile.mkdtemp(prefix="nti-receiver-")
            )
        self.workdir = Path(workdir)
        self.workdir.mkdir(parents=True, exist_ok=True)
        self.log = log.AppendOnlyLog(database)
        self.replay = state.SqliteReplayStore(database, policy=receiver.replay_policy)
        self.authorizations = state.AuthorizationLedger(database)
        self.reports = state.ReportStore(database)
        self._verify = verify_bundle or self._verify_receipt_only

    # -- adjudication -----------------------------------------------------

    def _verify_receipt_only(self, bundle: transport.Bundle, receiver: Receiver) -> dict:
        from . import verify as verify_module

        receipt_path = self.workdir / "incoming" / f"{bundle.bundle_id}.json"
        receipt_path.parent.mkdir(parents=True, exist_ok=True)
        receipt_path.write_text(json.dumps(bundle.receipt), encoding="utf-8")
        authorization_request = None
        if receiver.authorization:
            authorization_request = {
                **receiver.authorization,
                "require_post_quantum": (
                    receiver.require_post_quantum
                    or bool(receiver.authorization.get("require_post_quantum"))
                ),
                "authorizations": bundle.attachments.get("authorizations") or None,
                "used": self.authorizations.used(),
            }
        result = verify_module.verify_receipt(
            receipt_path=receipt_path,
            trust_store=receiver.trust_store,
            domain=receiver.domain,
            replay_store=self.replay,
            authorization_request=authorization_request,
        )
        report = result.as_dict()
        if receiver.required_evidence:
            missing = [
                name for name in receiver.required_evidence if not bundle.attachments.get(name)
            ]
            from . import verify as verify_module_2

            report["layers"]["required_evidence"] = {
                "verdict": verify_module_2.INCONCLUSIVE if missing else verify_module_2.PASS,
                "reasons": [f"required evidence missing: {name}" for name in missing],
                "detail": {"required": receiver.required_evidence, "missing": missing},
            }
            report["final_verdict"] = verify_module_2.combine(
                report["final_verdict"],
                report["layers"]["required_evidence"]["verdict"],
            )
            report["exit_code"] = {
                verify_module_2.PASS: verify_module_2.EXIT_VERIFIED,
                verify_module_2.FAIL: verify_module_2.EXIT_REJECTED,
                verify_module_2.INCONCLUSIVE: verify_module_2.EXIT_INCONCLUSIVE,
            }[report["final_verdict"]]
        return report

    def adjudicate(self, document: Any) -> Adjudication:
        bundle = transport.from_dict(document)
        existing = self.reports.get(bundle.bundle_id)
        if existing is not None:
            return Adjudication(bundle.bundle_id, existing, duplicate=True)

        report = self._verify(bundle, self.receiver)

        authorization_id = self._authorization_id(bundle)
        if authorization_id and report.get("final_verdict") == "PASS":
            # Consumption happens only on a pass, and it happens once. A second
            # presentation of the same authorisation is refused by the ledger
            # rather than by hope.
            if not self.authorizations.consume(
                authorization_id, receipt_id=bundle.receipt_id
            ):
                from . import verify as verify_module

                report["layers"]["authorization"] = {
                    "verdict": verify_module.FAIL,
                    "reasons": [
                        f"authorization_already_used: {authorization_id} was consumed by an "
                        "earlier receipt"
                    ],
                    "detail": {"authorization_id": authorization_id},
                }
                report["final_verdict"] = verify_module.FAIL
                report["exit_code"] = verify_module.EXIT_REJECTED

        self.reports.put(bundle.bundle_id, report)
        if report.get("final_verdict") == "PASS":
            self.replay.remember(bundle.receipt, domain=self.receiver.domain)
            # Only a first acceptance is logged. A replay that reached PASS under
            # a warn policy is the same acceptance seen twice, and logging it
            # twice would put the same receipt at two places in the chain.
            if not self.log.contains(bundle.receipt_id):
                self.log.append(
                    receipt_id=bundle.receipt_id,
                    receipt_digest=bundle.receipt.get("action", {}).get("payload_hash", "")
                    or report.get("receipt_digest", ""),
                    verdict=report.get("final_verdict", ""),
                    recorded_at=bundle.created_at or _now(),
                )
        return Adjudication(bundle.bundle_id, report)

    def _authorization_id(self, bundle: transport.Bundle) -> str | None:
        for document in bundle.attachments.get("authorizations") or []:
            if isinstance(document, dict) and isinstance(document.get("id"), str):
                return document["id"]
        return None


def make_self_signed_certificate(directory: str | Path, *, host: str = "localhost") -> tuple[Path, Path]:
    """A certificate for local use, and nothing more than that.

    Self-signed means exactly one party vouches for it: whoever generated it. The
    client in `client.py` pins this file as its CA, which is trust by delivery,
    not trust by a certificate authority.
    """
    import ipaddress
    from datetime import datetime, timedelta, timezone

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    cert_path = directory / "receiver.crt"
    key_path = directory / "receiver.key"
    if cert_path.exists() and key_path.exists():
        return cert_path, key_path

    key = ec.generate_private_key(ec.SECP256R1())
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)])
    now = datetime.now(timezone.utc)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=30))
        .add_extension(
            x509.SubjectAlternativeName(
                [
                    x509.DNSName(host),
                    x509.DNSName("localhost"),
                    # A client that connects to 127.0.0.1 needs the address in
                    # the certificate, or verification fails with an IP mismatch.
                    x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
                ]
            ),
            critical=False,
        )
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(key, hashes.SHA256())
    )
    key_path.write_bytes(
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    key_path.chmod(0o600)
    cert_path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    return cert_path, key_path


class _Handler(BaseHTTPRequestHandler):
    server_version = "nti-evidence/1"
    protocol_version = "HTTP/1.1"

    @property
    def service(self) -> EvidenceService:
        return self.server.service  # type: ignore[attr-defined]

    def log_message(self, fmt: str, *args) -> None:  # keep the test output readable
        if self.server.verbose:  # type: ignore[attr-defined]
            super().log_message(fmt, *args)

    # -- helpers ----------------------------------------------------------

    def _send(self, status: int, payload: dict) -> None:
        body = json.dumps(payload, indent=2, sort_keys=True).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_body(self) -> bytes:
        length = self.headers.get("Content-Length")
        if length is None:
            raise ServiceError("Content-Length is required")
        try:
            size = int(length)
        except ValueError as exc:
            raise ServiceError("Content-Length is not a number") from exc
        if size < 0 or size > MAX_BODY_BYTES:
            raise ServiceError(f"body is {size} bytes, the limit is {MAX_BODY_BYTES}")
        return self.rfile.read(size)

    # -- routes -----------------------------------------------------------

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path == "/v1/health":
            self._send(200, {
                "schema": SERVICE_SCHEMA,
                "status": "ok",
                "domain": self.service.receiver.domain,
                "policy_id": self.service.receiver.policy_id,
                "counts": self.service.reports.counts(),
            })
            return
        if parsed.path.startswith("/v1/reports/"):
            bundle_id = parsed.path.rsplit("/", 1)[-1]
            report = self.service.reports.get(bundle_id)
            if report is None:
                self._send(404, {"error": "no report for that bundle", "bundle_id": bundle_id})
                return
            self._send(200, {"schema": SERVICE_SCHEMA, "bundle_id": bundle_id, "report": report})
            return
        if parsed.path == "/v1/log":
            query = parse_qs(parsed.query)
            after = int((query.get("after") or ["0"])[0])
            limit = int((query.get("limit") or ["500"])[0])
            self._send(200, {
                "schema": SERVICE_SCHEMA,
                "entries": self.service.log.entries(after=after, limit=limit),
                "head": self.service.log.head(),
                "length": self.service.log.length(),
            })
            return
        if parsed.path == "/v1/reports":
            receipt_id = (parse_qs(parsed.query).get("receipt_id") or [None])[0]
            if not receipt_id:
                self._send(400, {"error": "receipt_id is required"})
                return
            reports = self.service.reports.by_receipt(receipt_id)
            self._send(200, {"schema": SERVICE_SCHEMA, "receipt_id": receipt_id, "reports": reports})
            return
        self._send(404, {"error": "no such route", "path": parsed.path})

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path == "/v1/log":
            try:
                document = json.loads(self._read_body().decode("utf-8"))
                outcome = self.service.log.ingest(document.get("entries") or [])
            except (ServiceError, ValueError, log.LogError) as error:
                self._send(400, {"error": str(error)})
                return
            if outcome.divergence is not None:
                # 409, not 200 with a note: the caller's history is not this
                # receiver's history, and applying the rest of it would build a
                # chain over a past we do not share.
                self._send(409, {
                    "error": str(outcome.divergence),
                    "divergence": {
                        "sequence": outcome.divergence.sequence,
                        "ours": outcome.divergence.ours,
                        "theirs": outcome.divergence.theirs,
                    },
                })
                return
            self._send(200, {
                "schema": SERVICE_SCHEMA,
                "accepted": outcome.accepted,
                "duplicates": outcome.duplicates,
                "head": self.service.log.head(),
            })
            return
        if parsed.path != "/v1/evidence":
            self._send(404, {"error": "no such route", "path": parsed.path})
            return
        try:
            raw = self._read_body()
        except ServiceError as exc:
            self._send(400, {"error": str(exc)})
            return
        try:
            document = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            self._send(400, {"error": f"body is not JSON: {exc}"})
            return
        if self.server.client_ca is not None:
            subject = _client_common_name(self.connection)
            provenance = document.get("provenance") if isinstance(document, dict) else None
            claimed = provenance.get("producer") if isinstance(provenance, dict) else None
            if subject is not None and claimed is not None and subject != claimed:
                # With mutual TLS the transport already knows who is calling, so a
                # bundle naming someone else is a contradiction, not a typo.
                self._send(403, {
                    "error": f"the client certificate names {subject!r}, the bundle says "
                             f"{claimed!r}",
                })
                return
        try:
            adjudication = self.service.adjudicate(document)
        except transport.BundleError as exc:
            # A malformed bundle is not a verdict. Saying FAIL would imply the
            # evidence was examined and contradicted, which is not what happened.
            self._send(400, {"error": f"malformed bundle: {exc}"})
            return
        except Exception as exc:  # noqa: BLE001 - a dropped connection tells the producer nothing
            # Without this, an unexpected error closes the socket and the
            # producer sees a reset. A 500 with the error is worse news and far
            # better evidence.
            self._send(500, {"error": f"{type(exc).__name__}: {exc}"})
            return
        self._send(200, adjudication.as_dict())


def make_certificate_authority(directory: str | Path) -> tuple[Path, Path]:
    """A development CA, so a client certificate can be issued and verified.

    This is not a public CA and must not be treated as one. It exists so mutual
    TLS can be exercised in a test and in the examples without a real PKI.
    """
    from datetime import datetime, timedelta, timezone

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    cert_path = directory / "ca.crt"
    key_path = directory / "ca.key"
    if cert_path.exists() and key_path.exists():
        return cert_path, key_path

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "nti development CA")])
    now = datetime.now(timezone.utc)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(key, hashes.SHA256())
    )
    cert_path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    key_path.chmod(0o600)
    return cert_path, key_path


def issue_client_certificate(
    ca_certificate: str | Path, ca_key: str | Path, common_name: str, directory: str | Path
) -> tuple[Path, Path]:
    """A client certificate whose CN is the producer name it may speak for."""
    from datetime import datetime, timedelta, timezone

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    cert_path = directory / f"{common_name}.crt"
    key_path = directory / f"{common_name}.key"

    authority = x509.load_pem_x509_certificate(Path(ca_certificate).read_bytes())
    authority_key = serialization.load_pem_private_key(Path(ca_key).read_bytes(), password=None)
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(timezone.utc)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)]))
        .issuer_name(authority.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
        .sign(authority_key, hashes.SHA256())
    )
    cert_path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    key_path.chmod(0o600)
    return cert_path, key_path


def _client_common_name(connection) -> str | None:
    """The CN of the verified peer certificate, or None when there is none."""
    try:
        certificate = connection.getpeercert()
    except (AttributeError, ValueError):
        return None
    for rdn in (certificate or {}).get("subject", ()):
        for name, value in rdn:
            if name == "commonName":
                return value
    return None


class EvidenceServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address: tuple[str, int], service: EvidenceService, *,
                 certfile: str | Path | None = None, keyfile: str | Path | None = None,
                 client_ca: str | Path | None = None, verbose: bool = False):
        super().__init__(address, _Handler)
        self.service = service
        self.verbose = verbose
        self.client_ca = client_ca
        if certfile is not None:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            context.load_cert_chain(certfile=str(certfile), keyfile=str(keyfile))
            if client_ca is not None:
                # Mutual TLS: the handshake fails for a caller with no certificate
                # the server's CA signed, before a byte of HTTP is read.
                context.verify_mode = ssl.CERT_REQUIRED
                context.load_verify_locations(cafile=str(client_ca))
            self.socket = context.wrap_socket(self.socket, server_side=True)
        self.scheme = "https" if certfile is not None else "http"

    @property
    def url(self) -> str:
        host, port = self.server_address[:2]
        return f"{self.scheme}://{host}:{port}"

    def run_in_thread(self) -> threading.Thread:
        thread = threading.Thread(target=self.serve_forever, daemon=True)
        thread.start()
        return thread

    def stop(self) -> None:
        self.shutdown()
        self.server_close()
