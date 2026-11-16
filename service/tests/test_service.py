# End-to-end tests of the PasskeyHub HTTP API against the real database in
# PASSKEYHUB_DATABASE_URL, with a software authenticator. Uses its own test
# applications (removed afterwards), so existing apps' data is untouched.
#
# Run: python -m pytest tests -q

import time
import uuid
from datetime import datetime, timedelta, timezone

import httpx
import jwt
import pytest
from fastapi.testclient import TestClient

from passkeyhub_service import cors, identity
from passkeyhub_service.api import app
from passkeyhub_service.config import ISSUER
from passkeyhub_service.db import SessionLocal, create_schema
from passkeyhub_service.models import PkApplication, PkChallenge
from tests.soft_authenticator import SoftAuthenticator, b64url

ORIGIN = "http://localhost:3000"
APP = "pkh-test"
INTROSPECT_APP = "pkh-test-introspect"
WRAPPED_APP = "pkh-test-wrapped"
TEST_APPS = [APP, INTROSPECT_APP, WRAPPED_APP]
SECRET = "test-secret-" + "x" * 24


@pytest.fixture(scope="session", autouse=True)
def test_apps():
    create_schema()
    db = SessionLocal()
    try:
        db.query(PkApplication).filter(PkApplication.app_key.in_(TEST_APPS)).delete(synchronize_session=False)
        db.add(PkApplication(
            app_key=APP, name="Test", rp_id="localhost", rp_name="Test", allowed_origins=[ORIGIN],
            token_mode="hs256", token_hs256_secret=SECRET, user_id_template="{sub}",
        ))
        db.add(PkApplication(
            app_key=INTROSPECT_APP, name="Test introspection", rp_id="localhost", rp_name="Test",
            allowed_origins=[ORIGIN], token_mode="introspection",
            token_introspection_url="http://app.test/whoami",
            user_id_template="{account_type}:{identifier}", username_claim="identifier",
        ))
        db.add(PkApplication(
            app_key=WRAPPED_APP, name="Test wrapped introspection", rp_id="localhost", rp_name="Test",
            allowed_origins=[ORIGIN], token_mode="introspection",
            token_introspection_url="http://app.test/getclient-me",
            user_id_template="client:{client_id}", username_claim="email", token_claims_path="result",
        ))
        db.commit()
        yield
        db.query(PkApplication).filter(PkApplication.app_key.in_(TEST_APPS)).delete(synchronize_session=False)
        db.commit()
    finally:
        db.close()
        cors.clear_cache()


@pytest.fixture
def client():
    return TestClient(app)


def token_for(sub="user-1", **extra):
    claims = {"sub": sub, "email": f"{sub}@example.com", "exp": datetime.now(timezone.utc) + timedelta(minutes=5)}
    claims.update(extra)
    return jwt.encode(claims, SECRET, algorithm="HS256")


def bearer(token):
    return {"Authorization": f"Bearer {token}"}


def register(client, token, device, app_key=APP, origin=ORIGIN, friendly_name="Test device"):
    r = client.post(f"/v1/apps/{app_key}/registration/options", headers=bearer(token))
    assert r.status_code == 200, r.text
    body = r.json()
    credential = device.create(body["options"], origin)
    return client.post(f"/v1/apps/{app_key}/registration/verify", headers=bearer(token), json={
        "challenge_id": body["challenge_id"], "credential": credential, "friendly_name": friendly_name,
    })


def sign_in(client, device, app_key=APP, origin=ORIGIN, bump_counter=True):
    r = client.post(f"/v1/apps/{app_key}/authentication/options")
    assert r.status_code == 200, r.text
    body = r.json()
    assertion = device.get(body["options"], origin, bump_counter=bump_counter)
    return client.post(f"/v1/apps/{app_key}/authentication/verify", json={
        "challenge_id": body["challenge_id"], "credential": assertion,
    })


def decode_result(client, result, app_key=APP):
    keys = client.get("/.well-known/jwks.json").json()["keys"]
    kid = jwt.get_unverified_header(result)["kid"]
    key = jwt.PyJWK(next(k for k in keys if k["kid"] == kid)).key
    return jwt.decode(result, key, algorithms=["ES256"], audience=app_key, issuer=ISSUER)


def unique_sub():
    return f"user-{uuid.uuid4().hex[:8]}"


# ── Happy path ──────────────────────────────────────────────────────────────

def test_register_then_sign_in_returns_signed_result(client):
    sub = unique_sub()
    device = SoftAuthenticator()
    r = register(client, token_for(sub), device)
    assert r.status_code == 201, r.text
    assert r.json()["credential"]["friendly_name"] == "Test device"

    r = sign_in(client, device)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["token_type"] == "passkeyhub-result+jwt"
    claims = decode_result(client, body["result"])
    assert claims["sub"] == sub
    assert claims["aud"] == APP
    assert claims["amr"] == ["passkey"]
    assert claims["attrs"] == {"sub": sub}
    assert claims["jti"]
    assert 0 < claims["exp"] - claims["iat"] <= 60


def test_registration_options_are_usernameless_and_user_verified(client):
    sub = unique_sub()
    options = client.post(f"/v1/apps/{APP}/registration/options", headers=bearer(token_for(sub))).json()["options"]
    assert options["rp"]["id"] == "localhost"
    assert options["authenticatorSelection"]["residentKey"] == "required"
    assert options["authenticatorSelection"]["userVerification"] == "required"
    assert options["user"]["name"] == f"{sub}@example.com"
    assert sub not in options["user"]["id"]  # random handle, never the app's ID


def test_second_registration_excludes_existing_credential(client):
    token = token_for(unique_sub())
    device = SoftAuthenticator()
    assert register(client, token, device).status_code == 201
    options = client.post(f"/v1/apps/{APP}/registration/options", headers=bearer(token)).json()["options"]
    assert [c["id"] for c in options["excludeCredentials"]] == [b64url(device.credential_id)]


def test_list_and_revoke_credentials(client):
    token = token_for(unique_sub())
    device = SoftAuthenticator()
    assert register(client, token, device).status_code == 201
    creds = client.get(f"/v1/apps/{APP}/credentials", headers=bearer(token)).json()["credentials"]
    assert len(creds) == 1

    other = token_for(unique_sub())
    assert client.delete(f"/v1/apps/{APP}/credentials/{creds[0]['id']}", headers=bearer(other)).status_code == 404

    assert client.delete(f"/v1/apps/{APP}/credentials/{creds[0]['id']}", headers=bearer(token)).status_code == 200
    assert client.get(f"/v1/apps/{APP}/credentials", headers=bearer(token)).json()["credentials"] == []
    assert sign_in(client, device).status_code == 401


# ── Recognising the app's user ──────────────────────────────────────────────

def test_registration_requires_a_valid_app_token(client):
    r = client.post(f"/v1/apps/{APP}/registration/options")
    assert r.status_code == 401 and r.json()["detail"]["code"] == "unauthorized"
    bad = jwt.encode({"sub": "x", "exp": time.time() + 60}, "wrong-secret-" + "y" * 20, algorithm="HS256")
    assert client.post(f"/v1/apps/{APP}/registration/options", headers=bearer(bad)).status_code == 401
    expired = jwt.encode({"sub": "x", "exp": time.time() - 10}, SECRET, algorithm="HS256")
    assert client.post(f"/v1/apps/{APP}/registration/options", headers=bearer(expired)).status_code == 401


def test_introspection_mode_builds_user_id_from_template(client, monkeypatch):
    seen = {}

    def fake_get(url, headers, timeout):
        seen["url"], seen["auth"] = url, headers["Authorization"]
        if headers["Authorization"] != "Bearer good-token":
            return httpx.Response(401, json={"detail": "Invalid token"})
        return httpx.Response(200, json={"identifier": "s@example.com", "account_type": "student", "exp": 9e9})

    monkeypatch.setattr(identity.httpx, "get", fake_get)
    device = SoftAuthenticator()
    r = register(client, "good-token", device, app_key=INTROSPECT_APP)
    assert r.status_code == 201, r.text
    assert seen == {"url": "http://app.test/whoami", "auth": "Bearer good-token"}

    claims = decode_result(client, sign_in(client, device, app_key=INTROSPECT_APP).json()["result"], INTROSPECT_APP)
    assert claims["sub"] == "student:s@example.com"
    assert claims["attrs"] == {"account_type": "student", "identifier": "s@example.com"}

    r = client.post(f"/v1/apps/{INTROSPECT_APP}/registration/options", headers=bearer("bad-token"))
    assert r.status_code == 401


def test_introspection_reads_claims_from_a_wrapped_response(client, monkeypatch):
    # Shape of the SSO platform's getclient-me / admin-me responses.
    body = {"status_code": 200, "status": "Success", "is_encrypted": False,
            "result": {"client_id": "CL123456", "email": "bank@example.com"}}
    monkeypatch.setattr(identity.httpx, "get", lambda url, headers, timeout: httpx.Response(200, json=body))
    device = SoftAuthenticator()
    assert register(client, "bank-token", device, app_key=WRAPPED_APP).status_code == 201

    claims = decode_result(client, sign_in(client, device, app_key=WRAPPED_APP).json()["result"], WRAPPED_APP)
    assert claims["sub"] == "client:CL123456"

    monkeypatch.setattr(identity.httpx, "get",
                        lambda url, headers, timeout: httpx.Response(200, json={"status_code": 200, "result": None}))
    r = client.post(f"/v1/apps/{WRAPPED_APP}/registration/options", headers=bearer("bank-token"))
    assert r.status_code == 502 and r.json()["detail"]["code"] == "token_check_unavailable"


def test_introspection_unreachable_is_502(client, monkeypatch):
    def boom(*a, **k):
        raise httpx.ConnectError("down")
    monkeypatch.setattr(identity.httpx, "get", boom)
    r = client.post(f"/v1/apps/{INTROSPECT_APP}/registration/options", headers=bearer("any"))
    assert r.status_code == 502 and r.json()["detail"]["code"] == "token_check_unavailable"


def test_token_missing_a_template_claim_is_rejected(client, monkeypatch):
    monkeypatch.setattr(identity.httpx, "get",
                        lambda url, headers, timeout: httpx.Response(200, json={"identifier": "s@example.com"}))
    r = client.post(f"/v1/apps/{INTROSPECT_APP}/registration/options", headers=bearer("t"))
    assert r.status_code == 401 and "account_type" in r.json()["detail"]["message"]


def test_register_challenge_cannot_be_completed_by_another_user(client):
    device = SoftAuthenticator()
    body = client.post(f"/v1/apps/{APP}/registration/options", headers=bearer(token_for(unique_sub()))).json()
    credential = device.create(body["options"], ORIGIN)
    r = client.post(f"/v1/apps/{APP}/registration/verify", headers=bearer(token_for(unique_sub())), json={
        "challenge_id": body["challenge_id"], "credential": credential,
    })
    assert r.status_code == 400 and r.json()["detail"]["code"] == "invalid_challenge"


# ── Ceremony hardening ──────────────────────────────────────────────────────

def test_register_rejects_wrong_origin(client):
    r = register(client, token_for(unique_sub()), SoftAuthenticator(), origin="https://evil.example.com")
    assert r.status_code == 400 and r.json()["detail"]["code"] == "verification_failed"


def test_register_rejects_authenticator_without_user_verification(client):
    assert register(client, token_for(unique_sub()), SoftAuthenticator(user_verification=False)).status_code == 400


def test_sign_in_challenge_is_single_use(client):
    device = SoftAuthenticator()
    assert register(client, token_for(unique_sub()), device).status_code == 201
    body = client.post(f"/v1/apps/{APP}/authentication/options").json()
    payload = {"challenge_id": body["challenge_id"], "credential": device.get(body["options"], ORIGIN)}
    assert client.post(f"/v1/apps/{APP}/authentication/verify", json=payload).status_code == 200
    r = client.post(f"/v1/apps/{APP}/authentication/verify", json=payload)
    assert r.status_code == 400 and r.json()["detail"]["code"] == "invalid_challenge"


def test_expired_challenge_is_rejected(client):
    device = SoftAuthenticator()
    assert register(client, token_for(unique_sub()), device).status_code == 201
    body = client.post(f"/v1/apps/{APP}/authentication/options").json()
    db = SessionLocal()
    try:
        db.get(PkChallenge, uuid.UUID(body["challenge_id"])).expires_at = datetime.now(timezone.utc) - timedelta(seconds=1)
        db.commit()
    finally:
        db.close()
    r = client.post(f"/v1/apps/{APP}/authentication/verify", json={
        "challenge_id": body["challenge_id"], "credential": device.get(body["options"], ORIGIN)})
    assert r.status_code == 400


def test_sign_in_rejects_wrong_origin(client):
    device = SoftAuthenticator()
    assert register(client, token_for(unique_sub()), device).status_code == 201
    assert sign_in(client, device, origin="https://evil.example.com").status_code == 401


def test_sign_in_rejects_sign_count_regression(client):
    device = SoftAuthenticator()
    assert register(client, token_for(unique_sub()), device).status_code == 201
    assert sign_in(client, device).status_code == 200
    assert sign_in(client, device, bump_counter=False).status_code == 401


def test_sign_in_rejects_unknown_credential(client):
    device = SoftAuthenticator()
    device.create({"rp": {"id": "localhost"}, "user": {"id": "AAAA"}, "challenge": "AAAA"}, ORIGIN)
    r = sign_in(client, device)
    assert r.status_code == 401 and r.json()["detail"]["code"] == "authentication_failed"


def test_sign_in_rejects_tampered_user_handle(client):
    device = SoftAuthenticator()
    assert register(client, token_for(unique_sub()), device).status_code == 201
    device.user_handle = b"someone-else"
    assert sign_in(client, device).status_code == 401


def test_passkey_from_one_app_does_not_work_in_another(client, monkeypatch):
    device = SoftAuthenticator()
    assert register(client, token_for(unique_sub()), device).status_code == 201
    assert sign_in(client, device, app_key=INTROSPECT_APP).status_code == 401


def test_unknown_application_is_404(client):
    r = client.post("/v1/apps/no-such-app/authentication/options")
    assert r.status_code == 404 and r.json()["detail"]["code"] == "unknown_application"


# ── CORS and public endpoints ───────────────────────────────────────────────

def test_cors_follows_each_apps_allowed_origins(client):
    cors.clear_cache()
    pre = {"Access-Control-Request-Method": "POST", "Access-Control-Request-Headers": "authorization,content-type"}
    ok = client.options(f"/v1/apps/{APP}/registration/options", headers={"Origin": ORIGIN, **pre})
    assert ok.status_code == 204
    assert ok.headers["access-control-allow-origin"] == ORIGIN
    assert "Authorization" in ok.headers["access-control-allow-headers"]
    assert "access-control-allow-credentials" not in ok.headers

    denied = client.options(f"/v1/apps/{APP}/registration/options", headers={"Origin": "https://evil.example.com", **pre})
    assert denied.status_code == 403

    r = client.post(f"/v1/apps/{APP}/authentication/options", headers={"Origin": ORIGIN})
    assert r.headers["access-control-allow-origin"] == ORIGIN
    r = client.post(f"/v1/apps/{APP}/authentication/options", headers={"Origin": "https://evil.example.com"})
    assert "access-control-allow-origin" not in r.headers


def test_jwks_and_health_are_public(client):
    r = client.get("/.well-known/jwks.json", headers={"Origin": "https://anything.example.com"})
    assert r.status_code == 200 and r.headers["access-control-allow-origin"] == "*"
    key = r.json()["keys"][0]
    assert key["kty"] == "EC" and key["crv"] == "P-256" and key["alg"] == "ES256" and "d" not in key
    assert client.get("/health").json()["status"] == "ok"
