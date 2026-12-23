"""The HTTP transport and the OIDC check in front of it.

Tokens are minted with openssl rather than a Python JWT library, so the tests
exercise the same RSA path the proxy implements and add no dependency to it. If
openssl is missing the class skips instead of pretending to pass.
"""
import base64
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

from ntiproxy.jsonstrict import loads_strict  # noqa: E402

ISSUER = "https://issuer.test"
AUDIENCE = "nti-proxy"


def have_openssl():
    try:
        subprocess.run(["openssl", "version"], capture_output=True, check=True)
        return True
    except (OSError, subprocess.CalledProcessError):
        return False


def b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


class Key:
    def __init__(self, directory, kid="test-key"):
        self.kid = kid
        self.key_path = os.path.join(directory, f"{kid}.pem")
        subprocess.run(
            ["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", self.key_path],
            check=True,
            capture_output=True,
        )
        text = subprocess.run(
            ["openssl", "rsa", "-in", self.key_path, "-pubout", "-text", "-noout"],
            check=True,
            capture_output=True,
            text=True,
        ).stdout
        self.modulus, self.exponent = self._parse(text)
        self.public_pem = subprocess.run(
            ["openssl", "rsa", "-in", self.key_path, "-pubout"], check=True, capture_output=True
        ).stdout

    @staticmethod
    def _parse(text):
        # OpenSSL 3.x prints "modulus:" and "publicExponent:" in lower case when
        # the text form comes from a private key, so match case-insensitively.
        digits = ""
        exponent = 65537
        collecting = False
        for line in text.splitlines():
            stripped = line.strip()
            lower = stripped.lower()
            if lower.startswith("modulus:"):
                collecting = True
                continue
            if lower.startswith("publicexponent:") or lower.startswith("exponent:"):
                collecting = False
                parts = stripped.split()
                for part in parts[1:]:
                    if part.startswith("0x"):
                        exponent = int(part, 16)
                        break
                    if part.isdigit():
                        exponent = int(part)
                        break
                continue
            if collecting:
                digits += stripped.replace(":", "").strip()
        return int(digits, 16), exponent

    def jwk(self, alg="RS256"):
        return {
            "kty": "RSA",
            "kid": self.kid,
            "use": "sig",
            "alg": alg,
            "n": b64url(self.modulus.to_bytes((self.modulus.bit_length() + 7) // 8, "big")),
            "e": b64url(self.exponent.to_bytes((self.exponent.bit_length() + 7) // 8, "big")),
        }

    def sign(self, header: dict, claims: dict, algorithm="sha256"):
        signing_input = (
            b64url(json.dumps(header).encode()) + "." + b64url(json.dumps(claims).encode())
        ).encode()
        signature = subprocess.run(
            ["openssl", "dgst", f"-{algorithm}", "-sign", self.key_path],
            input=signing_input,
            capture_output=True,
            check=True,
        ).stdout
        return signing_input.decode() + "." + b64url(signature)

    def token(self, claims=None, alg="RS256", kid=None, **overrides):
        now = int(time.time())
        body = {"iss": ISSUER, "aud": AUDIENCE, "sub": "svc-agent-1", "iat": now, "exp": now + 600}
        body.update(claims or {})
        header = {"alg": alg, "typ": "JWT", "kid": kid or self.kid}
        header.update(overrides)
        if alg == "RS256":
            return self.sign(header, body, "sha256")
        if alg == "RS512":
            return self.sign(header, body, "sha512")
        if alg == "none":
            return b64url(json.dumps(header).encode()) + "." + b64url(json.dumps(body).encode()) + "."
        raise ValueError(alg)


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class Proxy:
    def __init__(self, env_extra, policy=None):
        self.directory = tempfile.mkdtemp()
        self.policy_path = os.path.join(self.directory, "policy.json")
        self.receipts_path = os.path.join(self.directory, "receipts.jsonl")
        self.calls_path = os.path.join(self.directory, "calls.log")
        with open(self.policy_path, "w", encoding="utf-8") as handle:
            json.dump(policy or {"default": "deny", "allow": ["authorize_action"], "rules": []}, handle)
        self.port = free_port()
        self.env = dict(
            os.environ,
            NTI_DOWNSTREAM=f"{sys.executable} {os.path.join(HERE, 'fake_server.py')}",
            NTI_POLICY=self.policy_path,
            NTI_RECEIPTS=self.receipts_path,
            FAKE_CALLS=self.calls_path,
            **env_extra,
        )
        self.proc = subprocess.Popen(
            [sys.executable, os.path.join(ROOT, "proxy.py"), "--http", f"127.0.0.1:{self.port}"],
            env=self.env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )

    @property
    def base(self):
        return f"http://127.0.0.1:{self.port}"

    def wait_ready(self, timeout=15):
        deadline = time.time() + timeout
        while time.time() < deadline:
            if self.proc.poll() is not None:
                return False
            try:
                with urllib.request.urlopen(self.base + "/healthz", timeout=1) as response:
                    if response.status == 200:
                        return True
            except (urllib.error.URLError, ConnectionError, socket.timeout):
                time.sleep(0.1)
        return False

    def post(self, body, token=None, accept="application/json", raw=None):
        data = raw if raw is not None else json.dumps(body).encode()
        request = urllib.request.Request(self.base + "/mcp", data=data, method="POST")
        request.add_header("Content-Type", "application/json")
        request.add_header("Accept", accept)
        if token:
            request.add_header("Authorization", f"Bearer {token}")
        try:
            with urllib.request.urlopen(request, timeout=20) as response:
                payload = response.read()
                return response.status, payload, dict(response.headers)
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read(), dict(exc.headers)

    def get(self, path):
        try:
            with urllib.request.urlopen(self.base + path, timeout=10) as response:
                return response.status, response.read()
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read()

    def receipts(self):
        if not os.path.exists(self.receipts_path):
            return []
        with open(self.receipts_path, encoding="utf-8") as handle:
            return [loads_strict(line) for line in handle if line.strip()]

    def fake_calls(self):
        if not os.path.exists(self.calls_path):
            return []
        with open(self.calls_path, encoding="utf-8") as handle:
            return [line.strip() for line in handle if line.strip()]

    def stop(self):
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        for stream in (self.proc.stdout, self.proc.stderr):
            if stream:
                stream.close()


class JwksServer:
    """Serves a JWKS from a local http:// port, to exercise the fetch path."""

    def __init__(self, document):
        self.document = document
        self.port = free_port()
        body = json.dumps(document).encode()
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                return

            def do_GET(self):  # noqa: N802
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self.server = ThreadingHTTPServer(("127.0.0.1", self.port), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.url = f"http://127.0.0.1:{self.port}/jwks.json"

    def stop(self):
        self.server.shutdown()
        self.server.server_close()


@unittest.skipUnless(have_openssl(), "openssl is required to mint test tokens")
class OidcTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.mkdtemp()
        cls.key = Key(cls.directory)
        cls.other = Key(cls.directory, kid="other-key")
        cls.jwks_path = os.path.join(cls.directory, "jwks.json")
        with open(cls.jwks_path, "w", encoding="utf-8") as handle:
            json.dump({"keys": [cls.key.jwk()]}, handle)
        cls.env = {
            "NTI_OIDC_ISSUER": ISSUER,
            "NTI_OIDC_JWKS": cls.jwks_path,
            "NTI_OIDC_AUDIENCE": AUDIENCE,
        }

    def setUp(self):
        self.proxy = Proxy(self.env)
        started = self.proxy.wait_ready()
        if not started:
            stderr = self.proxy.proc.stderr.read() if self.proxy.proc.stderr else ""
            self.proxy.stop()
            self.fail(f"proxy did not start: {stderr}")

    def tearDown(self):
        self.proxy.stop()

    def test_healthz_reports_oidc(self):
        status, body = self.proxy.get("/healthz")
        self.assertEqual(status, 200)
        self.assertEqual(loads_strict(body)["auth"], "oidc")

    def test_valid_token_is_accepted_and_the_caller_is_recorded(self):
        token = self.key.token()
        status, body, _ = self.proxy.post(
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "authorize_action", "arguments": {"x": 1}}},
            token=token,
        )
        self.assertEqual(status, 200, body)
        self.assertIn("ok:authorize_action", body.decode())
        self.assertEqual(self.proxy.receipts()[0]["caller"], "svc-agent-1")

    def test_missing_token_is_refused_and_recorded(self):
        status, body, headers = self.proxy.post({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        self.assertEqual(status, 401)
        self.assertIn("invalid_token", headers.get("WWW-Authenticate", ""))
        record = self.proxy.receipts()[0]
        self.assertEqual(record["decision"], "Deny")
        self.assertIn("http 401", record["reason"])

    def test_expired_token_is_refused(self):
        token = self.key.token({"exp": int(time.time()) - 3600})
        status, _, _ = self.proxy.post({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, token=token)
        self.assertEqual(status, 401)

    def test_token_without_expiry_is_refused(self):
        token = self.key.token({"exp": None})
        status, _, _ = self.proxy.post({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, token=token)
        self.assertEqual(status, 401)

    def test_wrong_audience_is_refused(self):
        token = self.key.token({"aud": "someone-else"})
        status, _, _ = self.proxy.post({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, token=token)
        self.assertEqual(status, 401)

    def test_wrong_issuer_is_refused(self):
        token = self.key.token({"iss": "https://evil.test"})
        status, _, _ = self.proxy.post({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, token=token)
        self.assertEqual(status, 401)

    def test_alg_none_is_refused(self):
        token = self.key.token(alg="none")
        status, _, _ = self.proxy.post({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, token=token)
        self.assertEqual(status, 401)

    def test_hmac_algorithm_is_refused_even_with_a_valid_shape(self):
        header = {"alg": "HS256", "typ": "JWT", "kid": self.key.kid}
        body = {"iss": ISSUER, "aud": AUDIENCE, "sub": "x", "exp": int(time.time()) + 600}
        import hashlib
        import hmac as hmac_module

        signing_input = b64url(json.dumps(header).encode()) + "." + b64url(json.dumps(body).encode())
        signature = hmac_module.new(self.key.public_pem, signing_input.encode(), hashlib.sha256).digest()
        token = signing_input + "." + b64url(signature)
        status, _, _ = self.proxy.post({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, token=token)
        self.assertEqual(status, 401)

    def test_tampered_payload_is_refused(self):
        token = self.key.token()
        head, _, signature = token.split(".")
        forged = b64url(json.dumps({"iss": ISSUER, "aud": AUDIENCE, "sub": "attacker", "exp": int(time.time()) + 600}).encode())
        status, _, _ = self.proxy.post({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, token=f"{head}.{forged}.{signature}")
        self.assertEqual(status, 401)

    def test_unknown_kid_is_refused(self):
        token = self.other.token(kid="other-key")
        status, _, _ = self.proxy.post({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, token=token)
        self.assertEqual(status, 401)

    def test_rs512_is_refused_when_only_rs256_is_configured(self):
        token = self.key.token(alg="RS512")
        status, _, _ = self.proxy.post({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, token=token)
        self.assertEqual(status, 401)


@unittest.skipUnless(have_openssl(), "openssl is required to mint test tokens")
class JwksOverHttp(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.mkdtemp()
        self.key = Key(self.directory)

    def test_http_jwks_is_refused_without_the_insecure_switch(self):
        server = JwksServer({"keys": [self.key.jwk()]})
        try:
            proxy = Proxy(
                {"NTI_OIDC_ISSUER": ISSUER, "NTI_OIDC_JWKS": server.url, "NTI_OIDC_AUDIENCE": AUDIENCE}
            )
            self.assertFalse(proxy.wait_ready(timeout=5))
            proxy.proc.wait(timeout=10)
            self.assertEqual(proxy.proc.returncode, 2)
            proxy.stop()
        finally:
            server.stop()

    def test_http_jwks_works_when_explicitly_allowed(self):
        server = JwksServer({"keys": [self.key.jwk()]})
        proxy = None
        try:
            proxy = Proxy(
                {
                    "NTI_OIDC_ISSUER": ISSUER,
                    "NTI_OIDC_JWKS": server.url,
                    "NTI_OIDC_AUDIENCE": AUDIENCE,
                    "NTI_OIDC_ALLOW_INSECURE": "1",
                }
            )
            self.assertTrue(proxy.wait_ready())
            status, body, _ = proxy.post(
                {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "authorize_action", "arguments": {}}},
                token=self.key.token(),
            )
            self.assertEqual(status, 200, body)
        finally:
            if proxy:
                proxy.stop()
            server.stop()


class TransportTests(unittest.TestCase):
    def setUp(self):
        self.proxy = Proxy({"NTI_HTTP_ALLOW_ANONYMOUS": "1"})
        self.assertTrue(self.proxy.wait_ready())

    def tearDown(self):
        self.proxy.stop()

    def test_tools_call_round_trip(self):
        status, body, headers = self.proxy.post(
            {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "authorize_action", "arguments": {"a": 1}}}
        )
        self.assertEqual(status, 200)
        self.assertIn("ok:authorize_action", body.decode())
        self.assertIn("Mcp-Session-Id", headers) if "initialize" in body.decode() else None

    def test_initialize_returns_a_session_header(self):
        status, body, headers = self.proxy.post({"jsonrpc": "2.0", "id": 4, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}})
        self.assertEqual(status, 200)
        self.assertIn("Mcp-Session-Id", headers)

    def test_denied_call_never_reaches_the_server(self):
        status, body, _ = self.proxy.post(
            {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "delete_database", "arguments": {}}}
        )
        self.assertEqual(status, 200)
        self.assertIn("Denied by NTI", body.decode())
        self.assertNotIn("delete_database", " ".join(self.proxy.fake_calls()))
        self.assertEqual(self.proxy.receipts()[0]["decision"], "Deny")

    def test_notification_gets_202(self):
        status, body, _ = self.proxy.post({"jsonrpc": "2.0", "method": "notifications/initialized"})
        self.assertEqual(status, 202)
        self.assertEqual(body, b"")

    def test_batch_returns_a_batch(self):
        status, body, _ = self.proxy.post(
            [
                {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "authorize_action", "arguments": {}}},
                {"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {"name": "delete_database", "arguments": {}}},
            ]
        )
        self.assertEqual(status, 200)
        replies = loads_strict(body)
        self.assertEqual([reply["id"] for reply in replies], [7, 8])

    def test_sse_is_returned_when_the_client_asks_for_it(self):
        status, body, headers = self.proxy.post(
            {"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": "authorize_action", "arguments": {}}},
            accept="text/event-stream",
        )
        self.assertEqual(status, 200)
        self.assertTrue(headers.get("Content-Type", "").startswith("text/event-stream"))
        self.assertTrue(body.decode().startswith("event: message\ndata: "))

    def test_get_on_mcp_is_refused_with_allow_post(self):
        status, body = self.proxy.get("/mcp")
        self.assertEqual(status, 405)
        self.assertIn(b"POST", body)

    def test_unknown_path_is_404(self):
        status, _ = self.proxy.get("/nope")
        self.assertEqual(status, 404)

    def test_duplicate_key_in_the_body_is_refused(self):
        raw = b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"authorize_action","name":"delete_database"}}'
        status, body, _ = self.proxy.post(None, raw=raw)
        self.assertEqual(status, 400)
        self.assertEqual(loads_strict(body)["error"]["code"], -32700)
        self.assertIn("duplicate_key", self.proxy.receipts()[0]["reason"])

    def test_oversized_body_is_refused_before_it_is_read(self):
        # Announce a 5 MiB body, send nothing, and expect the refusal straight
        # away: a proxy that reads what it has already decided to reject can be
        # made to hold memory on demand.
        with socket.create_connection(("127.0.0.1", self.proxy.port), timeout=10) as sock:
            sock.sendall(
                b"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n"
                b"Content-Length: 5242880\r\n\r\n"
            )
            reply = sock.recv(4096).decode("utf-8", "ignore")
        self.assertIn("413", reply.splitlines()[0])
        self.assertIn("body too large", self.proxy.receipts()[0]["reason"])

    def test_missing_content_length_is_refused(self):
        import http.client

        connection = http.client.HTTPConnection("127.0.0.1", self.proxy.port, timeout=10)
        connection.putrequest("POST", "/mcp")
        connection.putheader("Content-Type", "application/json")
        connection.putheader("Transfer-Encoding", "chunked")
        connection.endheaders()
        connection.send(b"0\r\n\r\n")
        response = connection.getresponse()
        self.assertEqual(response.status, 411)
        connection.close()

    def test_parallel_calls_are_all_answered(self):
        results = []

        def worker(index):
            status, body, _ = self.proxy.post(
                {"jsonrpc": "2.0", "id": 100 + index, "method": "tools/call", "params": {"name": "authorize_action", "arguments": {"i": index}}}
            )
            results.append((status, loads_strict(body)["id"]))

        threads = [threading.Thread(target=worker, args=(index,)) for index in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=30)
        self.assertEqual(sorted(result[1] for result in results), [100 + index for index in range(8)])
        self.assertTrue(all(result[0] == 200 for result in results))


class StartupRefusals(unittest.TestCase):
    def _run(self, listen, env_extra=None):
        directory = tempfile.mkdtemp()
        policy_path = os.path.join(directory, "policy.json")
        with open(policy_path, "w", encoding="utf-8") as handle:
            json.dump({"default": "deny", "allow": [], "rules": []}, handle)
        env = dict(
            os.environ,
            NTI_DOWNSTREAM=f"{sys.executable} {os.path.join(HERE, 'fake_server.py')}",
            NTI_POLICY=policy_path,
            NTI_RECEIPTS=os.path.join(directory, "receipts.jsonl"),
            **(env_extra or {}),
        )
        return subprocess.run(
            [sys.executable, os.path.join(ROOT, "proxy.py"), "--http", listen],
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
        )

    def test_http_without_oidc_needs_an_explicit_switch(self):
        result = self._run(f"127.0.0.1:{free_port()}")
        self.assertEqual(result.returncode, 2)
        self.assertIn("NTI_HTTP_ALLOW_ANONYMOUS", result.stderr)

    def test_non_loopback_without_oidc_is_refused(self):
        result = self._run(f"0.0.0.0:{free_port()}", {"NTI_HTTP_ALLOW_ANONYMOUS": "1"})
        self.assertEqual(result.returncode, 2)
        self.assertIn("refusing to listen on 0.0.0.0", result.stderr)


if __name__ == "__main__":
    unittest.main()
