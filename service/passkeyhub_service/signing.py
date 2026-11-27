# passkeyhub_service/signing.py
#
# Signs sign-in results. After a passkey sign-in, PasskeyHub hands the browser
# a short-lived ES256 JWT naming the user; the browser passes it to the app's
# backend, which verifies it against the public keys at /.well-known/jwks.json
# (the passkeyhub backend SDK does this) and then runs its own login.

import base64
import hashlib
import os
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from passkeyhub_service.config import ENVIRONMENT, ISSUER, RESULT_TTL_SECONDS, SIGNING_KEY_FILE

RESULT_TYPE = "passkeyhub-result+jwt"

_private_key = None
_kid = None


def _load_or_create_key():
    path = Path(SIGNING_KEY_FILE)
    if path.exists():
        return serialization.load_pem_private_key(path.read_bytes(), password=None)
    if ENVIRONMENT == "production":
        raise RuntimeError(f"Signing key not found at {path}. In production, provide PASSKEYHUB_SIGNING_KEY_FILE "
                           "(e.g. from Key Vault) -- it is never generated automatically.")
    # Development convenience: create a key once and reuse it across restarts.
    key = ec.generate_private_key(ec.SECP256R1())
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ))
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return key


def _key():
    global _private_key, _kid
    if _private_key is None:
        _private_key = _load_or_create_key()
        der = _private_key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        _kid = base64.urlsafe_b64encode(hashlib.sha256(der).digest()[:12]).decode().rstrip("=")
    return _private_key, _kid


def issue_result(app_key: str, external_user_id: str, attributes: dict, credential_id) -> dict:
    """The signed sign-in result for an app's backend. Valid for
    RESULT_TTL_SECONDS and meant to be exchanged exactly once (jti)."""
    key, kid = _key()
    now = datetime.now(timezone.utc)
    claims = {
        "iss": ISSUER,
        "aud": app_key,
        "sub": external_user_id,
        "attrs": attributes,
        "cid": str(credential_id) if credential_id else None,
        "amr": ["passkey"],
        "jti": str(uuid.uuid4()),
        "iat": now,
        "exp": now + timedelta(seconds=RESULT_TTL_SECONDS),
    }
    token = jwt.encode(claims, key, algorithm="ES256", headers={"kid": kid, "typ": RESULT_TYPE})
    return {"result": token, "token_type": RESULT_TYPE, "expires_in": RESULT_TTL_SECONDS}


def sign_jwt(claims: dict, typ: str) -> str:
    """Signs any token PasskeyHub issues (ID tokens, the login page's signed
    request) with the same key published at /.well-known/jwks.json."""
    key, kid = _key()
    return jwt.encode(claims, key, algorithm="ES256", headers={"kid": kid, "typ": typ})


def verify_jwt(token: str, typ: str, audience: str) -> dict:
    """Verifies a token PasskeyHub signed itself. Raises jwt.InvalidTokenError."""
    key, _ = _key()
    if jwt.get_unverified_header(token).get("typ") != typ:
        raise jwt.InvalidTokenError("unexpected token type")
    return jwt.decode(token, key.public_key(), algorithms=["ES256"], audience=audience, issuer=ISSUER,
                      options={"require": ["exp", "iat"]})


def jwks() -> dict:
    key, kid = _key()
    jwk = jwt.algorithms.ECAlgorithm.to_jwk(key.public_key(), as_dict=True)
    jwk.update({"kid": kid, "use": "sig", "alg": "ES256"})
    return {"keys": [jwk]}
