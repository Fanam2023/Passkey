import json
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from passkeyhub import FanamLoginClient, FanamLoginError

ISSUER = "https://login.example.test"
CLIENT_ID = "fanam-guard"
KEY = ec.generate_private_key(ec.SECP256R1())
KID = "k1"


def jwks(key=KEY, kid=KID):
    jwk = jwt.algorithms.ECAlgorithm.to_jwk(key.public_key(), as_dict=True)
    jwk.update({"kid": kid, "alg": "ES256", "use": "sig"})
    return {"keys": [jwk]}


def id_token(**overrides):
    now = int(time.time())
    claims = {"iss": ISSUER, "aud": CLIENT_ID, "sub": "person-1", "app_user": "business:42",
              "auth_time": now, "iat": now, "exp": now + 300}
    claims.update(overrides)
    claims = {k: v for k, v in claims.items() if v is not None}
    return jwt.encode(claims, KEY, algorithm="ES256", headers={"kid": KID})


def client_returning(body):
    client = FanamLoginClient(ISSUER, CLIENT_ID, "secret", jwks=jwks())
    client._post = lambda *_: body
    return client


def test_exchange_returns_the_account_in_this_app():
    user = client_returning({"id_token": id_token()}).exchange_code("c", "v" * 43, "http://app/cb")
    assert user.app_user_id == "business:42"
    assert user.person_id == "person-1"


@pytest.mark.parametrize("overrides", [
    {"aud": "another-app"},
    {"iss": "https://evil.example"},
    {"exp": int(time.time()) - 3600},
    {"app_user": None},
])
def test_bad_id_tokens_are_rejected(overrides):
    with pytest.raises(FanamLoginError) as err:
        client_returning({"id_token": id_token(**overrides)}).exchange_code("c", "v" * 43, "http://app/cb")
    assert err.value.status == 401


def test_token_signed_by_another_key_is_rejected():
    other = ec.generate_private_key(ec.SECP256R1())
    forged = jwt.encode({"iss": ISSUER, "aud": CLIENT_ID, "sub": "p", "app_user": "business:1",
                         "iat": int(time.time()), "exp": int(time.time()) + 60}, other, algorithm="ES256",
                        headers={"kid": KID})
    with pytest.raises(FanamLoginError):
        client_returning({"id_token": forged}).exchange_code("c", "v" * 43, "http://app/cb")


def test_missing_arguments():
    with pytest.raises(FanamLoginError):
        client_returning({}).exchange_code("", "v", "http://app/cb")


# ── The real HTTP path against a tiny local server ──────────────────────────

class _Handler(BaseHTTPRequestHandler):
    def do_POST(self):  # noqa: N802
        length = int(self.headers.get("content-length", 0))
        self.server.seen.append((self.path, self.headers.get("authorization"), self.rfile.read(length)))
        status, body = self.server.reply
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps(body).encode())

    def log_message(self, *_):
        pass


@pytest.fixture
def server():
    srv = HTTPServer(("127.0.0.1", 0), _Handler)
    srv.seen, srv.reply = [], (200, {})
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    yield srv
    srv.shutdown()


def _client(server):
    return FanamLoginClient(f"http://127.0.0.1:{server.server_port}", CLIENT_ID, "s3cret", jwks=jwks())


def test_link_ticket_uses_basic_auth(server):
    server.reply = (200, {"ticket": "t", "expires_in": 300})
    assert _client(server).create_link_ticket("business:42", "a@b.com")["ticket"] == "t"
    path, auth, body = server.seen[0]
    assert path == "/oidc/link-tickets"
    assert auth.startswith("Basic ")
    assert json.loads(body)["app_user_id"] == "business:42"


def test_rejected_code_is_a_401(server):
    server.reply = (400, {"error": "invalid_grant"})
    with pytest.raises(FanamLoginError) as err:
        _client(server).exchange_code("c", "v" * 43, "http://app/cb")
    assert (err.value.code, err.value.status) == ("invalid_grant", 401)


def test_login_page_down_is_a_503(server):
    server.reply = (502, {})
    with pytest.raises(FanamLoginError) as err:
        _client(server).exchange_code("c", "v" * 43, "http://app/cb")
    assert err.value.status == 503
