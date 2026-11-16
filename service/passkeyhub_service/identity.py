# passkeyhub_service/identity.py
#
# Recognises an application's logged-in user from the app's OWN access token,
# so apps never send user IDs to PasskeyHub. Each application chooses one mode
# (pk_applications.token_mode):
#
#   introspection  GET token_introspection_url with "Authorization: Bearer <token>";
#                  a 200 JSON body is the claims (or the object at token_claims_path,
#                  e.g. "result"). No secret is shared with PasskeyHub.
#   hs256          verify the JWT locally with token_hs256_secret.
#   jwks           verify the JWT locally with the public keys at token_jwks_url.
#
# The claims then go through user_id_template (e.g. "{account_type}:{identifier}")
# to produce the external_user_id the passkey is bound to.

import string
from dataclasses import dataclass, field
from typing import Optional

import httpx
import jwt

from passkeyhub_service.config import INTROSPECTION_TIMEOUT_SECONDS
from passkeyhub_service.core import PasskeyError
from passkeyhub_service.models import PkApplication

USERNAME_FALLBACK_CLAIMS = ("email", "preferred_username", "identifier", "username", "sub")
DISPLAY_NAME_FALLBACK_CLAIMS = ("name",)

_jwks_clients: dict = {}


@dataclass
class AppUser:
    external_user_id: str
    username: str
    display_name: str
    attributes: dict = field(default_factory=dict)


def _unauthorized(message: str = "Sign in to the application first") -> PasskeyError:
    return PasskeyError("unauthorized", message, 401)


def template_fields(template: str) -> list:
    """Claim names a user_id_template refers to, e.g. ['account_type', 'identifier']."""
    return [name for _, name, _, _ in string.Formatter().parse(template) if name]


def _introspect(app: PkApplication, token: str) -> dict:
    if not app.token_introspection_url:
        raise PasskeyError("application_misconfigured", "token_introspection_url is not set", 500)
    try:
        response = httpx.get(
            app.token_introspection_url,
            headers={"Authorization": f"Bearer {token}"},
            timeout=INTROSPECTION_TIMEOUT_SECONDS,
        )
    except httpx.HTTPError:
        raise PasskeyError("token_check_unavailable", "Could not reach the application to check the sign-in", 502)
    if response.status_code in (401, 403):
        raise _unauthorized("The application rejected the sign-in token")
    if response.status_code != 200:
        raise PasskeyError("token_check_unavailable",
                           f"The application's token check returned {response.status_code}", 502)
    try:
        claims = response.json()
    except ValueError:
        raise PasskeyError("token_check_unavailable", "The application's token check did not return JSON", 502)
    # Apps that wrap their payload (e.g. {"status_code": 200, "result": {...}})
    # set token_claims_path to where the user's claims sit.
    for key in (app.token_claims_path or "").split("."):
        if key and isinstance(claims, dict):
            claims = claims.get(key)
    if not isinstance(claims, dict):
        raise PasskeyError("token_check_unavailable", "The application's token check did not return an object", 502)
    return claims


def _decode_options(app: PkApplication) -> dict:
    options = {"options": {"require": ["exp"]}}
    if app.token_audience:
        options["audience"] = app.token_audience
    else:
        options["options"]["verify_aud"] = False
    if app.token_issuer:
        options["issuer"] = app.token_issuer
    return options


def _verify_hs256(app: PkApplication, token: str) -> dict:
    if not app.token_hs256_secret:
        raise PasskeyError("application_misconfigured", "token_hs256_secret is not set", 500)
    try:
        return jwt.decode(token, app.token_hs256_secret, algorithms=["HS256"], **_decode_options(app))
    except jwt.InvalidTokenError:
        raise _unauthorized("The sign-in token is invalid or expired")


def _verify_jwks(app: PkApplication, token: str) -> dict:
    if not app.token_jwks_url:
        raise PasskeyError("application_misconfigured", "token_jwks_url is not set", 500)
    client = _jwks_clients.get(app.token_jwks_url)
    if client is None:
        client = jwt.PyJWKClient(app.token_jwks_url, cache_keys=True, lifespan=300)
        _jwks_clients[app.token_jwks_url] = client
    try:
        key = client.get_signing_key_from_jwt(token).key
        return jwt.decode(token, key, algorithms=["RS256", "ES256", "PS256", "EdDSA"], **_decode_options(app))
    except jwt.PyJWKClientError:
        raise PasskeyError("token_check_unavailable", "Could not load the application's signing keys", 502)
    except jwt.InvalidTokenError:
        raise _unauthorized("The sign-in token is invalid or expired")


def claims_for_token(app: PkApplication, token: Optional[str]) -> dict:
    if not token:
        raise _unauthorized()
    mode = (app.token_mode or "introspection").lower()
    if mode == "introspection":
        return _introspect(app, token)
    if mode == "hs256":
        return _verify_hs256(app, token)
    if mode == "jwks":
        return _verify_jwks(app, token)
    raise PasskeyError("application_misconfigured", f"Unknown token_mode '{app.token_mode}'", 500)


def _first_claim(claims: dict, preferred: Optional[str], fallbacks: tuple) -> Optional[str]:
    for name in ((preferred,) if preferred else ()) + fallbacks:
        value = claims.get(name)
        if value not in (None, ""):
            return str(value)
    return None


def resolve_app_user(app: PkApplication, token: Optional[str]) -> AppUser:
    """The app's logged-in user, from the app's own token. Raises 401 when the
    token is missing/invalid or lacks a claim the user_id_template needs."""
    claims = claims_for_token(app, token)
    fields = template_fields(app.user_id_template)
    missing = [f for f in fields if claims.get(f) in (None, "")]
    if missing:
        raise _unauthorized(f"The sign-in token has no {', '.join(missing)}")

    external_user_id = app.user_id_template.format_map({f: claims[f] for f in fields})
    username = _first_claim(claims, app.username_claim, USERNAME_FALLBACK_CLAIMS) or external_user_id
    display_name = _first_claim(claims, app.display_name_claim, DISPLAY_NAME_FALLBACK_CLAIMS) or username
    return AppUser(
        external_user_id=external_user_id,
        username=username,
        display_name=display_name,
        attributes={f: claims[f] for f in fields},
    )
