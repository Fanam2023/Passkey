import threading
import time
from dataclasses import dataclass, field
from typing import Optional

import jwt

RESULT_TYPE = "passkeyhub-result+jwt"


class PasskeyResultError(Exception):
    """The passkey result is missing, forged, expired, for another app, or
    already used. `code` is stable; reply 401 to the browser."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass
class VerifiedPasskeyUser:
    external_user_id: str
    attributes: dict = field(default_factory=dict)
    credential_id: Optional[str] = None
    claims: dict = field(default_factory=dict)


class InMemoryReplayCache:
    """Remembers used result IDs until they expire, so each result logs in
    once. Per process: with several backend instances behind a load balancer,
    pass a shared implementation (e.g. Redis SET NX with expiry) that has the
    same `mark_used(jti, expires_at) -> bool` method."""

    def __init__(self):
        self._seen: dict = {}
        self._lock = threading.Lock()

    def mark_used(self, jti: str, expires_at: float) -> bool:
        """True the first time a jti is seen, False on any reuse."""
        now = time.time()
        with self._lock:
            for key in [k for k, exp in self._seen.items() if exp < now]:
                del self._seen[key]
            if jti in self._seen:
                return False
            self._seen[jti] = expires_at
            return True


class PasskeyHubVerifier:
    """Verifies PasskeyHub sign-in results for one application.

    issuer       PasskeyHub's public base URL (its PASSKEYHUB_ISSUER).
    app_key      Your application's key in PasskeyHub.
    jwks_url     Defaults to <issuer>/.well-known/jwks.json; keys are cached.
    replay_cache Defaults to an in-process cache (see InMemoryReplayCache).
    leeway       Allowed clock skew in seconds.
    """

    def __init__(self, issuer: str, app_key: str, jwks_url: Optional[str] = None,
                 replay_cache=None, leeway: int = 5, jwks_client=None):
        if not issuer or not app_key:
            raise ValueError("issuer and app_key are required")
        self.issuer = issuer.rstrip("/")
        self.app_key = app_key
        self.leeway = leeway
        self.replay_cache = replay_cache or InMemoryReplayCache()
        self._jwks = jwks_client or jwt.PyJWKClient(
            jwks_url or f"{self.issuer}/.well-known/jwks.json", cache_keys=True, lifespan=300
        )

    def verify(self, result: Optional[str]) -> VerifiedPasskeyUser:
        if not result or not isinstance(result, str):
            raise PasskeyResultError("missing_result", "No passkey result was sent")

        try:
            header = jwt.get_unverified_header(result)
        except jwt.InvalidTokenError:
            raise PasskeyResultError("invalid_result", "The passkey result is malformed")
        if header.get("typ") != RESULT_TYPE or header.get("alg") != "ES256":
            raise PasskeyResultError("invalid_result", "Not a PasskeyHub result")

        try:
            key = self._jwks.get_signing_key_from_jwt(result).key
        except jwt.PyJWKClientError:
            raise PasskeyResultError("keys_unavailable", "Could not load PasskeyHub's public keys")

        try:
            claims = jwt.decode(
                result, key, algorithms=["ES256"], audience=self.app_key, issuer=self.issuer,
                leeway=self.leeway, options={"require": ["exp", "iat", "iss", "aud", "sub", "jti"]},
            )
        except jwt.ExpiredSignatureError:
            raise PasskeyResultError("expired_result", "The passkey result has expired; sign in again")
        except jwt.InvalidAudienceError:
            raise PasskeyResultError("wrong_application", "The passkey result is for another application")
        except jwt.InvalidTokenError:
            raise PasskeyResultError("invalid_result", "The passkey result could not be verified")

        if not self.replay_cache.mark_used(claims["jti"], float(claims["exp"]) + self.leeway):
            raise PasskeyResultError("result_already_used", "This passkey result was already used")

        return VerifiedPasskeyUser(
            external_user_id=claims["sub"],
            attributes=dict(claims.get("attrs") or {}),
            credential_id=claims.get("cid"),
            claims=claims,
        )
