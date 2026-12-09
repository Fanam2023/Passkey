# passkeyhub_service/account.py
#
# "My passkeys" page on the common login page. A person signs in here with a
# passkey (a short sign-in of its own, separate from every app) and sees the
# passkeys on their devices and the apps they use them for; they can rename a
# passkey or remove one from a lost device.
#
#   GET    /account                          the page
#   POST   /account/signin/{options,verify}  passkey sign-in for this page only
#   GET    /account/api/me                   passkeys + linked apps
#   PATCH  /account/api/passkeys/{id}        rename
#   DELETE /account/api/passkeys/{id}        remove
#   POST   /account/signout
#
# JSON calls must carry "X-PKH-Account: 1", which a plain cross-site form or
# link can't send, and other sites get no CORS access to these paths.

import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, Field
from sqlalchemy import func
from sqlalchemy.orm import Session

from passkeyhub_service.config import ACCOUNT_COOKIE_NAME, ACCOUNT_SESSION_SECONDS, ISSUER
from passkeyhub_service.core import PasskeyError, _credential_summary
from passkeyhub_service.db import get_db
from passkeyhub_service.login import _client_info, _login_service, active_session, start_session
from passkeyhub_service.login_page import render_account
from passkeyhub_service.models import PkCredential, PkLoginClient, PkLoginLink, PkUser

router = APIRouter(tags=["my passkeys"])

COOKIE_PATH = "/account"


class SignInRequest(BaseModel):
    challenge_id: str
    credential: dict


class RenameRequest(BaseModel):
    friendly_name: str = Field(min_length=1, max_length=255)


def _require_header(request: Request) -> None:
    if request.headers.get("x-pkh-account") != "1":
        raise PasskeyError("forbidden", "Missing request header", 403)


def _person(db: Session, request: Request) -> PkUser:
    _require_header(request)
    session = active_session(db, request, cookie=ACCOUNT_COOKIE_NAME, purpose="account")
    person = db.get(PkUser, session.person_id) if session else None
    if not person:
        raise PasskeyError("signed_out", "Sign in with your passkey to see your passkeys", 401)
    return person


def _own_credential(db: Session, person: PkUser, credential_id: str) -> PkCredential:
    try:
        cred_uuid = uuid.UUID(credential_id)
    except ValueError:
        cred_uuid = None
    cred = db.query(PkCredential).filter(
        PkCredential.id == cred_uuid, PkCredential.user_id == person.id, PkCredential.revoked_at.is_(None),
    ).first() if cred_uuid else None
    if not cred:
        raise PasskeyError("credential_not_found", "Passkey not found", 404)
    return cred


@router.get("/account", response_class=HTMLResponse, include_in_schema=False)
def account_page():
    return render_account()


@router.post("/account/signin/options")
def signin_options(request: Request, db: Session = Depends(get_db)):
    _require_header(request)
    return _login_service(db).begin_authentication()


@router.post("/account/signin/verify")
def signin_verify(body: SignInRequest, request: Request, db: Session = Depends(get_db)):
    _require_header(request)
    service = _login_service(db)
    signed_in = service.finish_authentication(body.challenge_id, body.credential, **_client_info(request))
    person = service._find_user(signed_in.external_user_id)
    raw = start_session(db, person.id, datetime.now(timezone.utc), purpose="account",
                        seconds=ACCOUNT_SESSION_SECONDS)
    db.commit()
    response = JSONResponse({"signed_in": True})
    response.set_cookie(ACCOUNT_COOKIE_NAME, raw, max_age=ACCOUNT_SESSION_SECONDS, path=COOKIE_PATH,
                        httponly=True, secure=ISSUER.startswith("https://"), samesite="strict")
    return response


@router.get("/account/api/me")
def me(request: Request, db: Session = Depends(get_db)):
    person = _person(db, request)
    passkeys = db.query(PkCredential).filter(
        PkCredential.user_id == person.id, PkCredential.revoked_at.is_(None)
    ).order_by(PkCredential.created_at).all()
    apps = db.query(PkLoginClient.name).join(PkLoginLink, PkLoginLink.client_id == PkLoginClient.id).filter(
        PkLoginLink.person_id == person.id, PkLoginClient.is_active.is_(True)
    ).order_by(PkLoginClient.name).all()
    return {
        "display_name": person.display_name,
        "passkeys": [_credential_summary(c) for c in passkeys],
        "apps": [name for (name,) in apps],
    }


@router.patch("/account/api/passkeys/{credential_id}")
def rename(credential_id: str, body: RenameRequest, request: Request, db: Session = Depends(get_db)):
    person = _person(db, request)
    cred = _own_credential(db, person, credential_id)
    cred.friendly_name = body.friendly_name.strip()[:255]
    db.commit()
    return _credential_summary(cred)


@router.delete("/account/api/passkeys/{credential_id}")
def remove(credential_id: str, request: Request, db: Session = Depends(get_db)):
    person = _person(db, request)
    cred = _own_credential(db, person, credential_id)
    _login_service(db).revoke_credential(person.external_user_id, str(cred.id), **_client_info(request))
    return {"message": "Passkey removed"}


@router.post("/account/signout")
def signout(request: Request, db: Session = Depends(get_db)):
    _require_header(request)
    session = active_session(db, request, cookie=ACCOUNT_COOKIE_NAME, purpose="account")
    if session:
        session.revoked_at = func.now()
        db.commit()
    response = JSONResponse({"signed_out": True})
    response.delete_cookie(ACCOUNT_COOKIE_NAME, path=COOKIE_PATH)
    return response
