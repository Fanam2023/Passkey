# passkeyhub_service/api.py
#
# PasskeyHub HTTP API. Every application route is under /v1/apps/{app_key}/.
#
#   POST   /v1/apps/{app}/registration/options     Bearer <app token>
#   POST   /v1/apps/{app}/registration/verify      Bearer <app token>
#   POST   /v1/apps/{app}/authentication/options
#   POST   /v1/apps/{app}/authentication/verify    -> { result: <signed JWT>, ... }
#   GET    /v1/apps/{app}/credentials              Bearer <app token>
#   DELETE /v1/apps/{app}/credentials/{id}         Bearer <app token>
#   GET    /.well-known/jwks.json                  public keys for verifying results
#   GET    /health
#
# Common login page (OpenID Connect), see login.py:
#   GET    /.well-known/openid-configuration, /oidc/authorize, /oidc/logout
#   POST   /oidc/token, /oidc/link-tickets         app backends
#
# Run: uvicorn passkeyhub_service.api:app --port 8100

from typing import Any, Optional

from fastapi import Depends, FastAPI, Request, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from passkeyhub_service import __version__
from passkeyhub_service.core import PasskeyError, PasskeyService
from passkeyhub_service.cors import per_app_cors
from passkeyhub_service.db import get_db
from passkeyhub_service.account import router as account_router
from passkeyhub_service.identity import resolve_app_user
from passkeyhub_service.login import OAuthError, oauth_error_handler, router as login_router
from passkeyhub_service.signing import issue_result, jwks

app = FastAPI(
    title="PasskeyHub",
    version=__version__,
    description="Passkey (WebAuthn) registration and sign-in for any application.",
)
app.middleware("http")(per_app_cors)
app.include_router(login_router)
app.include_router(account_router)
app.add_exception_handler(OAuthError, oauth_error_handler)


@app.exception_handler(PasskeyError)
async def passkey_error_handler(_: Request, exc: PasskeyError):
    return JSONResponse(status_code=exc.status_code, content={"detail": {"code": exc.code, "message": exc.message}})


# ── Request bodies ──────────────────────────────────────────────────────────

class RegistrationVerifyRequest(BaseModel):
    challenge_id: str
    credential: dict[str, Any]
    friendly_name: Optional[str] = Field(default=None, max_length=255)


class AuthenticationVerifyRequest(BaseModel):
    challenge_id: str
    credential: dict[str, Any]


# ── Helpers ─────────────────────────────────────────────────────────────────

def _bearer(request: Request) -> Optional[str]:
    header = request.headers.get("authorization", "")
    if header.lower().startswith("bearer "):
        return header[7:].strip() or None
    return None


def _client(request: Request) -> dict:
    return {
        "ip": request.client.host if request.client else None,
        "user_agent": request.headers.get("user-agent"),
    }


# ── Registration (the app's logged-in user adds a passkey) ──────────────────

@app.post("/v1/apps/{app_key}/registration/options", tags=["registration"])
def registration_options(app_key: str, request: Request, db: Session = Depends(get_db)):
    service = PasskeyService(db, app_key)
    user = resolve_app_user(service.app, _bearer(request))
    return service.begin_registration(user.external_user_id, user.username, user.display_name, user.attributes)


@app.post("/v1/apps/{app_key}/registration/verify", status_code=status.HTTP_201_CREATED, tags=["registration"])
def registration_verify(app_key: str, body: RegistrationVerifyRequest, request: Request,
                        db: Session = Depends(get_db)):
    service = PasskeyService(db, app_key)
    user = resolve_app_user(service.app, _bearer(request))
    credential = service.finish_registration(
        user.external_user_id, body.challenge_id, body.credential, body.friendly_name, **_client(request)
    )
    return {"message": "Passkey registered", "credential": credential}


# ── Sign-in (usernameless) ──────────────────────────────────────────────────

@app.post("/v1/apps/{app_key}/authentication/options", tags=["authentication"])
def authentication_options(app_key: str, db: Session = Depends(get_db)):
    return PasskeyService(db, app_key).begin_authentication()


@app.post("/v1/apps/{app_key}/authentication/verify", tags=["authentication"])
def authentication_verify(app_key: str, body: AuthenticationVerifyRequest, request: Request,
                          db: Session = Depends(get_db)):
    service = PasskeyService(db, app_key)
    user = service.finish_authentication(body.challenge_id, body.credential, **_client(request))
    # The browser hands this to the app's backend, which verifies it and runs
    # its own login (passkeyhub backend SDK).
    return issue_result(app_key, user.external_user_id, user.attributes, user.credential_id)


# ── Managing passkeys (the app's logged-in user) ────────────────────────────

@app.get("/v1/apps/{app_key}/credentials", tags=["credentials"])
def list_credentials(app_key: str, request: Request, db: Session = Depends(get_db)):
    service = PasskeyService(db, app_key)
    user = resolve_app_user(service.app, _bearer(request))
    return {"credentials": service.list_credentials(user.external_user_id)}


@app.delete("/v1/apps/{app_key}/credentials/{credential_id}", tags=["credentials"])
def revoke_credential(app_key: str, credential_id: str, request: Request, db: Session = Depends(get_db)):
    service = PasskeyService(db, app_key)
    user = resolve_app_user(service.app, _bearer(request))
    service.revoke_credential(user.external_user_id, credential_id, **_client(request))
    return {"message": "Passkey removed"}


# ── Public ──────────────────────────────────────────────────────────────────

@app.get("/.well-known/jwks.json", tags=["public"])
def public_keys():
    return jwks()


@app.get("/health", tags=["public"])
def health():
    return {"status": "ok", "version": __version__}
