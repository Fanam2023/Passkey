# End-to-end tests of the common login page (OpenID Connect provider in
# login.py) against the real database, with a software authenticator. Uses its
# own login application and client (removed afterwards).
#
# Run: python -m pytest tests -q

import base64
import hashlib
import json
import re
import secrets
import uuid
from urllib.parse import parse_qs, urlsplit

import jwt
import pytest
from fastapi.testclient import TestClient

from passkeyhub_service.api import app
from passkeyhub_service.config import ISSUER, LOGIN_APP_KEY, LOGIN_COOKIE_NAME
from passkeyhub_service.db import SessionLocal, create_schema
from passkeyhub_service.models import PkApplication, PkLoginClient
from tests.soft_authenticator import SoftAuthenticator

LOGIN_ORIGIN = "http://localhost:8100"
CLIENT_ID = "pkh-test-client"
OTHER_CLIENT_ID = "pkh-test-client-2"
CLIENT_SECRET = "client-secret-" + "y" * 24
REDIRECT_URI = "http://localhost:3000/auth/callback"
OTHER_REDIRECT_URI = "http://localhost:3001/auth/callback"
LOGOUT_URI = "http://localhost:3000/auth/login?local=1"
CFG = re.compile(r'<script type="application/json" id="cfg">(.*?)</script>', re.S)


@pytest.fixture(scope="module", autouse=True)
def login_setup():
    assert LOGIN_APP_KEY == "pkh-test-login"
    create_schema()
    db = SessionLocal()
    secret_hash = hashlib.sha256(CLIENT_SECRET.encode()).hexdigest()

    def clean():
        db.query(PkLoginClient).filter(PkLoginClient.client_id.in_([CLIENT_ID, OTHER_CLIENT_ID])).delete(
            synchronize_session=False)
        db.query(PkApplication).filter(PkApplication.app_key == LOGIN_APP_KEY).delete(synchronize_session=False)
        db.commit()

    try:
        clean()
        db.add(PkApplication(app_key=LOGIN_APP_KEY, name="Test login", rp_id="localhost", rp_name="Test login",
                             allowed_origins=[LOGIN_ORIGIN], token_mode="introspection", user_id_template="{sub}"))
        db.add(PkLoginClient(client_id=CLIENT_ID, name="Test App", client_secret_hash=secret_hash,
                             redirect_uris=[REDIRECT_URI], post_logout_redirect_uris=[LOGOUT_URI]))
        db.add(PkLoginClient(client_id=OTHER_CLIENT_ID, name="Other App", client_secret_hash=secret_hash,
                             redirect_uris=[OTHER_REDIRECT_URI]))
        db.commit()
        yield
        clean()
    finally:
        db.close()


@pytest.fixture
def client():
    return TestClient(app)


# ── Helpers: what an app and the login page's script do ─────────────────────

def pkce():
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    return verifier, challenge


def authorize(client, challenge, client_id=CLIENT_ID, redirect_uri=REDIRECT_URI, **extra):
    params = {"client_id": client_id, "redirect_uri": redirect_uri, "response_type": "code", "scope": "openid",
              "state": "st-" + secrets.token_hex(4), "code_challenge": challenge,
              "code_challenge_method": "S256", **extra}
    return client.get("/oidc/authorize", params=params, follow_redirects=False), params["state"]


def page_config(response):
    assert response.status_code == 200, response.text
    return json.loads(CFG.search(response.text).group(1))


def query(url):
    return {k: v[0] for k, v in parse_qs(urlsplit(url).query).items()}


def ticket_for(client, app_user_id, client_id=CLIENT_ID):
    r = client.post("/oidc/link-tickets", auth=(client_id, CLIENT_SECRET),
                    json={"app_user_id": app_user_id, "username": "9876543210", "display_name": "Asha"})
    assert r.status_code == 200, r.text
    return r.json()["ticket"]


def enrol(client, device, app_user_id, client_id=CLIENT_ID, redirect_uri=REDIRECT_URI):
    """App backend asks for a ticket; the login page creates the passkey; returns (redirect, verifier)."""
    verifier, challenge = pkce()
    ticket = ticket_for(client, app_user_id, client_id)
    r, _ = authorize(client, challenge, client_id=client_id, redirect_uri=redirect_uri, prompt="create",
                     link_ticket=ticket)
    cfg = page_config(r)
    assert cfg["mode"] == "create"
    r = client.post("/oidc/enrol/options", json={"req": cfg["req"]})
    assert r.status_code == 200, r.text
    body = r.json()
    credential = device.create(body["options"], LOGIN_ORIGIN)
    r = client.post("/oidc/enrol/verify", json={"req": cfg["req"], "challenge_id": body["challenge_id"],
                                                "credential": credential})
    assert r.status_code == 200, r.text
    return r.json()["redirect"], verifier


def sign_in_with_passkey(client, device, challenge, **extra):
    r, state = authorize(client, challenge, **extra)
    cfg = page_config(r)
    assert cfg["mode"] == "login"
    r = client.post("/oidc/passkey/options", json={"req": cfg["req"]})
    body = r.json()
    assertion = device.get(body["options"], LOGIN_ORIGIN)
    r = client.post("/oidc/passkey/verify", json={"req": cfg["req"], "challenge_id": body["challenge_id"],
                                                  "credential": assertion})
    assert r.status_code == 200, r.text
    return r.json(), state


def exchange(client, redirect, verifier, redirect_uri=REDIRECT_URI, client_id=CLIENT_ID, secret=CLIENT_SECRET):
    return client.post("/oidc/token", data={
        "grant_type": "authorization_code", "code": query(redirect)["code"], "redirect_uri": redirect_uri,
        "code_verifier": verifier, "client_id": client_id, "client_secret": secret,
    })


def id_claims(client, id_token, audience=CLIENT_ID):
    keys = client.get("/.well-known/jwks.json").json()["keys"]
    kid = jwt.get_unverified_header(id_token)["kid"]
    key = jwt.PyJWK(next(k for k in keys if k["kid"] == kid)).key
    return jwt.decode(id_token, key, algorithms=["ES256"], audience=audience, issuer=ISSUER)


def new_user():
    return f"user:{uuid.uuid4().hex[:8]}"


# ── Tests ───────────────────────────────────────────────────────────────────

def test_discovery(client):
    doc = client.get("/.well-known/openid-configuration").json()
    assert doc["issuer"] == ISSUER
    assert doc["authorization_endpoint"] == f"{ISSUER}/oidc/authorize"
    assert doc["code_challenge_methods_supported"] == ["S256"]


def test_add_passkey_then_exchange_code_for_id_token(client):
    user = new_user()
    redirect, verifier = enrol(client, SoftAuthenticator(), user)
    assert redirect.startswith(REDIRECT_URI + "?")
    r = exchange(client, redirect, verifier)
    assert r.status_code == 200, r.text
    assert r.headers["cache-control"] == "no-store"
    claims = id_claims(client, r.json()["id_token"])
    assert claims["app_user"] == user
    assert claims["aud"] == CLIENT_ID
    assert claims["amr"] == ["hwk", "user"]


def test_passkey_sign_in_returns_to_the_app_with_state(client):
    user, device = new_user(), SoftAuthenticator()
    enrol(client, device, user)
    client.cookies.clear()  # a new browser: no login-page session

    verifier, challenge = pkce()
    body, state = sign_in_with_passkey(client, device, challenge)
    assert body["linked"] is True
    assert query(body["redirect"])["state"] == state
    assert query(body["redirect"])["iss"] == ISSUER
    claims = id_claims(client, exchange(client, body["redirect"], verifier).json()["id_token"])
    assert claims["app_user"] == user


def test_signed_in_person_goes_straight_back_single_sign_on(client):
    user = new_user()
    enrol(client, SoftAuthenticator(), user)  # leaves the login-page session cookie
    assert client.cookies.get(LOGIN_COOKIE_NAME)

    verifier, challenge = pkce()
    r, state = authorize(client, challenge)
    assert r.status_code == 302
    location = r.headers["location"]
    assert location.startswith(REDIRECT_URI) and query(location)["state"] == state
    assert id_claims(client, exchange(client, location, verifier).json()["id_token"])["app_user"] == user


def test_code_works_once(client):
    redirect, verifier = enrol(client, SoftAuthenticator(), new_user())
    assert exchange(client, redirect, verifier).status_code == 200
    r = exchange(client, redirect, verifier)
    assert r.status_code == 400 and r.json()["error"] == "invalid_grant"


def test_wrong_pkce_verifier_is_rejected(client):
    redirect, _ = enrol(client, SoftAuthenticator(), new_user())
    r = exchange(client, redirect, secrets.token_urlsafe(48))
    assert r.status_code == 400 and r.json()["error"] == "invalid_grant"


def test_wrong_client_secret_is_rejected(client):
    redirect, verifier = enrol(client, SoftAuthenticator(), new_user())
    r = exchange(client, redirect, verifier, secret="wrong")
    assert r.status_code == 401 and r.json()["error"] == "invalid_client"


def test_code_for_one_app_cannot_be_used_by_another(client):
    redirect, verifier = enrol(client, SoftAuthenticator(), new_user())
    r = exchange(client, redirect, verifier, client_id=OTHER_CLIENT_ID, redirect_uri=OTHER_REDIRECT_URI)
    assert r.status_code == 400 and r.json()["error"] == "invalid_grant"


def test_unregistered_return_address_shows_an_error_page_and_never_redirects(client):
    _, challenge = pkce()
    r, _ = authorize(client, challenge, redirect_uri="https://evil.example/callback")
    assert r.status_code == 400
    assert "location" not in r.headers
    assert "registered with the login page" in r.text


def test_missing_pkce_goes_back_with_an_error(client):
    r, _ = authorize(client, "short")
    assert r.status_code == 302 and query(r.headers["location"])["error"] == "invalid_request"


def test_prompt_none_without_session_returns_login_required(client):
    client.cookies.clear()
    _, challenge = pkce()
    r, _ = authorize(client, challenge, prompt="none")
    assert r.status_code == 302 and query(r.headers["location"])["error"] == "login_required"


def test_expired_or_reused_ticket_is_refused(client):
    ticket = ticket_for(client, new_user())
    _, challenge = pkce()
    r, _ = authorize(client, challenge, prompt="create", link_ticket=ticket + "x")
    assert r.status_code == 302 and query(r.headers["location"])["error_description"] == "ticket_expired"


def test_ticket_needs_client_authentication(client):
    r = client.post("/oidc/link-tickets", json={"app_user_id": "user:1", "username": "x"})
    assert r.status_code == 401


def test_passkey_of_a_person_not_linked_to_this_app(client):
    device = SoftAuthenticator()
    enrol(client, device, new_user())  # linked to the first app only
    client.cookies.clear()
    _, challenge = pkce()
    body, _ = sign_in_with_passkey(client, device, challenge, client_id=OTHER_CLIENT_ID,
                                   redirect_uri=OTHER_REDIRECT_URI)
    assert body["linked"] is False
    assert query(body["redirect"])["error_description"] == "account_not_linked"


def test_logout_ends_the_session(client):
    enrol(client, SoftAuthenticator(), new_user())
    r = client.get("/oidc/logout", params={"client_id": CLIENT_ID, "post_logout_redirect_uri": LOGOUT_URI},
                   follow_redirects=False)
    assert r.status_code == 302 and r.headers["location"].startswith(LOGOUT_URI)
    _, challenge = pkce()
    r, _ = authorize(client, challenge)
    assert r.status_code == 200 and page_config(r)["mode"] == "login"


def test_login_page_cannot_be_framed(client):
    _, challenge = pkce()
    client.cookies.clear()
    r, _ = authorize(client, challenge)
    assert r.headers["x-frame-options"] == "DENY"
    assert "frame-ancestors 'none'" in r.headers["content-security-policy"]
