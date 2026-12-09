"""Common Fanam login page, for an app's backend.

The login page signs the person in with their passkey and sends the browser
back to the app with a one-time code. The app's frontend posts that code (and
its PKCE code_verifier) to the app's backend, which calls exchange_code() and
then runs its own login for the account it names:

    from passkeyhub import FanamLoginClient, FanamLoginError

    login = FanamLoginClient(issuer="https://login.example.com",
                             client_id="fanam-guard", client_secret=SECRET)

    user = login.exchange_code(code, code_verifier, redirect_uri)   # raises FanamLoginError
    user.app_user_id        # the account in THIS app, e.g. "business:42"

To let a signed-in user set up passkey sign-in, ask for a one-time ticket and
send the browser to the login page with prompt=create&link_ticket=<ticket>:

    ticket = login.create_link_ticket("business:42", username="a@b.com", display_name="Asha")

Uses only the standard library and PyJWT.
"""

import base64
import json
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Optional

import jwt


class FanamLoginError(Exception):
    """status 401: the code or token was rejected (sign in again).
    status 503: the login page could not be reached or its keys loaded."""

    def __init__(self, code: str, message: str, status: int = 401):
        super().__init__(message)
        self.code = code
        self.message = message
        self.status = status


@dataclass
class FanamLoginUser:
    app_user_id: str               # the person's account in this app, e.g. "business:42"
    person_id: str                 # the person on the login page (same across apps)
    auth_time: Optional[int] = None
    claims: dict = field(default_factory=dict)


class FanamLoginClient:
    """issuer         the login page's public base URL (PasskeyHub's PASSKEYHUB_ISSUER)
    client_id      this app's client id on the login page
    client_secret  this app's secret from register-login-client
    jwks           optional key set (dict) instead of fetching <issuer>/.well-known/jwks.json"""

    def __init__(self, issuer: str, client_id: str, client_secret: str, timeout: float = 10,
                 leeway: int = 30, jwks: Optional[dict] = None):
        if not issuer or not client_id or not client_secret:
            raise ValueError("issuer, client_id and client_secret are required")
        self.issuer = issuer.rstrip("/")
        self.client_id = client_id
        self.client_secret = client_secret
        self.timeout = timeout
        self.leeway = leeway
        self._jwks = jwt.PyJWKSet.from_dict(jwks) if jwks else None
        self._jwks_client = None if jwks else jwt.PyJWKClient(
            f"{self.issuer}/.well-known/jwks.json", cache_keys=True, lifespan=300)

    # ── Public ───────────────────────────────────────────────────────────────

    def exchange_code(self, code: str, code_verifier: str, redirect_uri: str) -> FanamLoginUser:
        if not code or not code_verifier or not redirect_uri:
            raise FanamLoginError("invalid_request", "code, code_verifier and redirect_uri are required")
        body = self._post("/oidc/token", urllib.parse.urlencode({
            "grant_type": "authorization_code", "code": code,
            "code_verifier": code_verifier, "redirect_uri": redirect_uri,
        }).encode(), "application/x-www-form-urlencoded")
        claims = self.verify_id_token(body.get("id_token"))
        if not claims.get("app_user"):
            raise FanamLoginError("invalid_token", "The sign-in names no account in this app")
        return FanamLoginUser(app_user_id=claims["app_user"], person_id=claims["sub"],
                              auth_time=claims.get("auth_time"), claims=claims)

    def create_link_ticket(self, app_user_id: str, username: str, display_name: Optional[str] = None) -> dict:
        """{"ticket": ..., "expires_in": 300} for the app's signed-in user."""
        return self._post("/oidc/link-tickets", json.dumps({
            "app_user_id": app_user_id, "username": username, "display_name": display_name or username,
        }).encode(), "application/json")

    def verify_id_token(self, token: Optional[str]) -> dict:
        if not token:
            raise FanamLoginError("invalid_token", "No ID token was returned")
        try:
            header = jwt.get_unverified_header(token)
        except jwt.InvalidTokenError:
            raise FanamLoginError("invalid_token", "The ID token is malformed")
        if header.get("alg") != "ES256":
            raise FanamLoginError("invalid_token", "Unexpected ID token algorithm")
        key = self._key(token, header.get("kid"))
        try:
            return jwt.decode(token, key, algorithms=["ES256"], audience=self.client_id, issuer=self.issuer,
                              leeway=self.leeway, options={"require": ["exp", "iat", "iss", "aud", "sub"]})
        except jwt.InvalidTokenError:
            raise FanamLoginError("invalid_token", "The sign-in could not be verified")

    # ── Internals ────────────────────────────────────────────────────────────

    def _key(self, token: str, kid: Optional[str]):
        if self._jwks is not None:
            for jwk in self._jwks.keys:
                if jwk.key_id == kid:
                    return jwk.key
            raise FanamLoginError("invalid_token", "Unknown signing key")
        try:
            return self._jwks_client.get_signing_key_from_jwt(token).key
        except jwt.PyJWKClientError:
            raise FanamLoginError("login_unavailable", "Could not load the login page's keys", 503)

    def _post(self, path: str, data: bytes, content_type: str) -> dict:
        basic = base64.b64encode(
            f"{urllib.parse.quote(self.client_id, safe='')}:{urllib.parse.quote(self.client_secret, safe='')}"
            .encode()).decode()
        request = urllib.request.Request(f"{self.issuer}{path}", data=data, method="POST", headers={
            "Content-Type": content_type, "Authorization": f"Basic {basic}", "Accept": "application/json",
        })
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                return json.loads(response.read().decode() or "{}")
        except urllib.error.HTTPError as exc:
            if exc.code >= 500:
                raise FanamLoginError("login_unavailable", "The login page is unavailable", 503)
            try:
                error = json.loads(exc.read().decode()).get("error") or "login_failed"
            except (ValueError, AttributeError):
                error = "login_failed"
            raise FanamLoginError(error, "Sign-in could not be completed. Please sign in again.")
        except (urllib.error.URLError, TimeoutError, OSError):
            raise FanamLoginError("login_unavailable", "The login page could not be reached", 503)
