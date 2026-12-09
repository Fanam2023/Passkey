# passkeyhub_service/login.py
#
# Common login page: a small OpenID Connect provider (authorization code flow
# with PKCE) on top of PasskeyHub's passkeys. Every connected app sends its
# users here; one passkey, created on this page's domain, signs them in to all
# of them, and the page's own session gives single sign-on.
#
#   GET  /.well-known/openid-configuration   discovery document
#   GET  /oidc/authorize                     the login page (or straight back, if already signed in)
#   POST /oidc/token                         app backend: one-time code -> ID token
#   POST /oidc/link-tickets                  app backend: "add a passkey" ticket for its signed-in user
#   GET  /oidc/logout                        end the login page's session
#   POST /oidc/passkey/{options,verify}      called by the login page itself: sign in
#   POST /oidc/enrol/{options,verify}        ... create a passkey for the ticket's account
#   POST /oidc/link/{options,verify}         ... link the ticket's account to an existing passkey
#
# Each app signs in on its own by default: the login page remembers nobody, so
# opening another app asks for the passkey again, and an app's Log Out affects
# only that app. Apps with single_sign_on = TRUE share a remembered sign-in.
#
# People: each pk_users row of the login application (LOGIN_APP_KEY) is one
# person; pk_login_links records which account the person is in each app. A
# link is made when a person adds a passkey from inside an app, where the
# app's backend vouches for its signed-in user with a one-time ticket.

import base64
import hashlib
import hmac
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Optional
from urllib.parse import parse_qs, unquote, urlencode, urlsplit

import jwt
from fastapi import APIRouter, Depends, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse, Response
from pydantic import BaseModel, Field
from sqlalchemy import func, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from passkeyhub_service.config import (
    ID_TOKEN_TTL_SECONDS, ISSUER, LOGIN_APP_KEY, LOGIN_CODE_TTL_SECONDS, LOGIN_COOKIE_NAME,
    LOGIN_REQUEST_TTL_SECONDS, LOGIN_SESSION_SECONDS, LOGIN_TICKET_TTL_SECONDS,
)
from passkeyhub_service.core import PasskeyError, PasskeyService
from passkeyhub_service.db import get_db
from passkeyhub_service.login_page import render_error, render_message, render_page
from passkeyhub_service.models import (
    PkLoginClient, PkLoginCode, PkLoginLink, PkLoginSession, PkLoginTicket, PkUser,
)
from passkeyhub_service.signing import sign_jwt, verify_jwt

router = APIRouter(tags=["common login"])

REQUEST_TYP = "login-request+jwt"
REQUEST_AUDIENCE = f"{ISSUER}/oidc/authorize"
ASSETS_DIR = Path(__file__).with_name("static")


class OAuthError(Exception):
    """An error for an app's backend, in the OAuth 2.0 shape {error, error_description}."""

    def __init__(self, error: str, description: str, status_code: int = 400):
        super().__init__(description)
        self.error = error
        self.description = description
        self.status_code = status_code


async def oauth_error_handler(_: Request, exc: OAuthError):
    headers = {"Cache-Control": "no-store"}
    if exc.status_code == 401:
        headers["WWW-Authenticate"] = 'Basic realm="passkeyhub"'
    return JSONResponse(status_code=exc.status_code, headers=headers,
                        content={"error": exc.error, "error_description": exc.description})


# ── Helpers ─────────────────────────────────────────────────────────────────

def _now() -> datetime:
    return datetime.now(timezone.utc)


def _hash(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def _client_info(request: Request) -> dict:
    return {
        "ip": request.client.host if request.client else None,
        "user_agent": request.headers.get("user-agent"),
    }


def _with_params(uri: str, params: dict) -> str:
    query = urlencode({k: v for k, v in params.items() if v not in (None, "")})
    return f"{uri}{'&' if urlsplit(uri).query else '?'}{query}"


def _find_client(db: Session, client_id: Optional[str]) -> Optional[PkLoginClient]:
    if not client_id:
        return None
    return db.query(PkLoginClient).filter(
        PkLoginClient.client_id == client_id, PkLoginClient.is_active.is_(True)
    ).first()


def _authenticate_client(db: Session, request: Request, client_id: Optional[str],
                         client_secret: Optional[str]) -> PkLoginClient:
    """client_secret_basic (Authorization header) or client_secret_post (body)."""
    header = request.headers.get("authorization", "")
    if header.lower().startswith("basic "):
        try:
            decoded = base64.b64decode(header[6:].strip()).decode()
        except (ValueError, UnicodeDecodeError):
            raise OAuthError("invalid_client", "Client authentication failed", 401)
        raw_id, _, raw_secret = decoded.partition(":")
        client_id, client_secret = unquote(raw_id), unquote(raw_secret)
    client = _find_client(db, client_id)
    if not client or not client_secret or not hmac.compare_digest(client.client_secret_hash, _hash(client_secret)):
        raise OAuthError("invalid_client", "Client authentication failed", 401)
    return client


def _login_service(db: Session) -> PasskeyService:
    return PasskeyService(db, LOGIN_APP_KEY)


def _sign_request(params: dict) -> str:
    """The authorize request, signed, so the page's later calls can't change it."""
    now = _now()
    claims = {**params, "iss": ISSUER, "aud": REQUEST_AUDIENCE, "iat": now,
              "exp": now + timedelta(seconds=LOGIN_REQUEST_TTL_SECONDS)}
    return sign_jwt(claims, REQUEST_TYP)


def _read_request(token: str, mode: str) -> dict:
    try:
        req = verify_jwt(token, REQUEST_TYP, REQUEST_AUDIENCE)
    except jwt.InvalidTokenError:
        req = None
    if not req or req.get("mode") != mode:
        raise PasskeyError("request_expired", "This sign-in page has expired. Go back to the app and try again.", 400)
    return req


def _client_for_request(db: Session, req: dict) -> PkLoginClient:
    client = _find_client(db, req.get("client_id"))
    if not client or req.get("redirect_uri") not in (client.redirect_uris or []):
        raise PasskeyError("unknown_client", "This app is no longer connected to the login page", 400)
    return client


def active_session(db: Session, request: Request, cookie: str = LOGIN_COOKIE_NAME,
                   purpose: str = "sso") -> Optional[PkLoginSession]:
    raw = request.cookies.get(cookie)
    if not raw:
        return None
    return db.query(PkLoginSession).filter(
        PkLoginSession.session_hash == _hash(raw),
        PkLoginSession.purpose == purpose,
        PkLoginSession.revoked_at.is_(None),
        PkLoginSession.expires_at > func.now(),
    ).first()


def start_session(db: Session, person_id: uuid.UUID, auth_time: datetime, purpose: str = "sso",
                  seconds: int = LOGIN_SESSION_SECONDS) -> str:
    raw = secrets.token_urlsafe(32)
    db.add(PkLoginSession(session_hash=_hash(raw), person_id=person_id, auth_time=auth_time, purpose=purpose,
                          expires_at=auth_time + timedelta(seconds=seconds)))
    return raw


def _remember_for_sso(db: Session, client: PkLoginClient, person_id: uuid.UUID,
                      auth_time: datetime) -> Optional[str]:
    """A cross-app session only for apps that opted in to single sign-on.
    By default each app signs in on its own and the login page remembers nobody."""
    return start_session(db, person_id, auth_time) if client.single_sign_on else None


def _set_session_cookie(response: Response, raw: Optional[str]) -> None:
    if raw:
        response.set_cookie(LOGIN_COOKIE_NAME, raw, max_age=LOGIN_SESSION_SECONDS, path="/", httponly=True,
                            secure=ISSUER.startswith("https://"), samesite="lax")


def _link(db: Session, client: PkLoginClient, person_id: uuid.UUID) -> Optional[PkLoginLink]:
    return db.query(PkLoginLink).filter(
        PkLoginLink.client_id == client.id, PkLoginLink.person_id == person_id
    ).first()


def _issue_code(db: Session, client: PkLoginClient, person_id: uuid.UUID, app_user_id: str,
                req: dict, auth_time: datetime) -> str:
    """Stores a one-time code and returns the app's return address carrying it."""
    raw = secrets.token_urlsafe(32)
    db.add(PkLoginCode(
        code_hash=_hash(raw), client_id=client.id, person_id=person_id, app_user_id=app_user_id,
        redirect_uri=req["redirect_uri"], code_challenge=req["code_challenge"], nonce=req.get("nonce"),
        auth_time=auth_time, expires_at=_now() + timedelta(seconds=LOGIN_CODE_TTL_SECONDS),
    ))
    return _with_params(req["redirect_uri"], {"code": raw, "state": req["state"], "iss": ISSUER})


def _error_back(req: dict, error: str, description: str) -> str:
    return _with_params(req["redirect_uri"], {"error": error, "error_description": description,
                                              "state": req.get("state"), "iss": ISSUER})


def _ticket_expired() -> PasskeyError:
    return PasskeyError("ticket_expired", "This link has expired. Go back to the app and try again.", 400)


def _valid_ticket(db: Session, client: PkLoginClient, *, raw: Optional[str] = None,
                  ticket_id: Optional[str] = None) -> Optional[PkLoginTicket]:
    query = db.query(PkLoginTicket).filter(
        PkLoginTicket.client_id == client.id,
        PkLoginTicket.consumed_at.is_(None),
        PkLoginTicket.expires_at > func.now(),
    )
    if raw:
        return query.filter(PkLoginTicket.ticket_hash == _hash(raw)).first()
    try:
        return query.filter(PkLoginTicket.id == uuid.UUID(str(ticket_id))).first()
    except ValueError:
        return None


def _person_for_ticket(db: Session, service: PasskeyService, client: PkLoginClient,
                       ticket: PkLoginTicket) -> PkUser:
    """The person already linked to this app account, or a new person linked to it."""
    def linked():
        link = db.query(PkLoginLink).filter(
            PkLoginLink.client_id == client.id, PkLoginLink.app_user_id == ticket.app_user_id
        ).first()
        return db.get(PkUser, link.person_id) if link else None

    person = linked()
    if person:
        return person
    person = service._get_or_create_user(f"person:{uuid.uuid4()}", ticket.username, ticket.display_name, {})
    db.add(PkLoginLink(person_id=person.id, client_id=client.id, app_user_id=ticket.app_user_id))
    try:
        db.flush()
    except IntegrityError:  # two tabs enrolling at once: use the link the other one made
        db.rollback()
        person = linked()
        if not person:
            raise
    return person


# ── Discovery ───────────────────────────────────────────────────────────────

@router.get("/.well-known/openid-configuration")
def discovery():
    return {
        "issuer": ISSUER,
        "authorization_endpoint": f"{ISSUER}/oidc/authorize",
        "token_endpoint": f"{ISSUER}/oidc/token",
        "jwks_uri": f"{ISSUER}/.well-known/jwks.json",
        "end_session_endpoint": f"{ISSUER}/oidc/logout",
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["ES256"],
        "scopes_supported": ["openid"],
        "claims_supported": ["sub", "app_user", "auth_time", "amr", "nonce"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post"],
        "prompt_values_supported": ["none", "login", "create"],
        "authorization_response_iss_parameter_supported": True,
    }


# ── The login page ──────────────────────────────────────────────────────────

@router.get("/oidc/authorize", response_class=HTMLResponse)
def authorize(request: Request, db: Session = Depends(get_db),
              client_id: str = "", redirect_uri: str = "", response_type: str = "", scope: str = "",
              state: str = "", code_challenge: str = "", code_challenge_method: str = "",
              nonce: Optional[str] = None, prompt: Optional[str] = None, link_ticket: Optional[str] = None):
    client = _find_client(db, client_id)
    if not client:
        return render_error("This app isn't connected to the login page.")
    if redirect_uri not in (client.redirect_uris or []):
        # Never send anyone to an address the app didn't register.
        return render_error("This app's return address isn't registered with the login page.")

    req = {"client_id": client.client_id, "redirect_uri": redirect_uri, "state": state,
           "code_challenge": code_challenge, "nonce": nonce}
    if response_type != "code":
        return RedirectResponse(_error_back(req, "unsupported_response_type", "Only response_type=code"), 302)
    if "openid" not in scope.split():
        return RedirectResponse(_error_back(req, "invalid_scope", "scope must include openid"), 302)
    if not state:
        return RedirectResponse(_error_back(req, "invalid_request", "state is required"), 302)
    if code_challenge_method != "S256" or not 43 <= len(code_challenge) <= 128:
        return RedirectResponse(_error_back(req, "invalid_request", "PKCE with S256 is required"), 302)

    prompts = set((prompt or "").split())
    use_app_login = _error_back(req, "access_denied", "use_app_login")

    if "create" in prompts:  # set up passkey sign-in for the app's signed-in user
        ticket = _valid_ticket(db, client, raw=link_ticket)
        if not ticket:
            return RedirectResponse(_error_back(req, "invalid_request", "ticket_expired"), 302)
        return render_page("create", _sign_request({**req, "mode": "create", "ticket": str(ticket.id)}),
                           client.name, cancel_url=_error_back(req, "access_denied", "cancelled"),
                           display_name=ticket.display_name)

    # Single sign-on only for apps that opted in; otherwise always ask for the passkey.
    session = active_session(db, request) if client.single_sign_on and "login" not in prompts else None
    if session:
        link = _link(db, client, session.person_id)
        if link:  # single sign-on: straight back to the app
            url = _issue_code(db, client, session.person_id, link.app_user_id, req, session.auth_time)
            db.commit()
            return RedirectResponse(url, 302)
    if "none" in prompts:
        return RedirectResponse(_error_back(req, "login_required", "not_signed_in"), 302)

    mode = "not_linked" if session else "login"
    return render_page(mode, _sign_request({**req, "mode": "login"}), client.name, cancel_url=use_app_login)


class PageRequest(BaseModel):
    req: str


class PageCredential(BaseModel):
    req: str
    challenge_id: str
    credential: dict[str, Any]
    friendly_name: Optional[str] = Field(default=None, max_length=255)


@router.post("/oidc/passkey/options")
def signin_options(body: PageRequest, db: Session = Depends(get_db)):
    _read_request(body.req, "login")
    return _login_service(db).begin_authentication()


@router.post("/oidc/passkey/verify")
def signin_verify(body: PageCredential, request: Request, db: Session = Depends(get_db)):
    req = _read_request(body.req, "login")
    client = _client_for_request(db, req)
    service = _login_service(db)
    signed_in = service.finish_authentication(body.challenge_id, body.credential, **_client_info(request))
    person = service._find_user(signed_in.external_user_id)

    now = _now()
    session_raw = _remember_for_sso(db, client, person.id, now)
    link = _link(db, client, person.id)
    if link:
        url = _issue_code(db, client, person.id, link.app_user_id, req, now)
    else:  # a passkey of someone with no account linked in this app
        url = _error_back(req, "access_denied", "account_not_linked")
    db.commit()

    response = JSONResponse({"redirect": url, "linked": bool(link)})
    _set_session_cookie(response, session_raw)
    return response


@router.post("/oidc/enrol/options")
def enrol_options(body: PageRequest, db: Session = Depends(get_db)):
    req = _read_request(body.req, "create")
    client = _client_for_request(db, req)
    ticket = _valid_ticket(db, client, ticket_id=req.get("ticket"))
    if not ticket:
        raise _ticket_expired()
    service = _login_service(db)
    person = _person_for_ticket(db, service, client, ticket)
    return service.begin_registration(person.external_user_id, ticket.username, ticket.display_name, {})


@router.post("/oidc/enrol/verify")
def enrol_verify(body: PageCredential, request: Request, db: Session = Depends(get_db)):
    req = _read_request(body.req, "create")
    client = _client_for_request(db, req)
    ticket = _valid_ticket(db, client, ticket_id=req.get("ticket"))
    if not ticket:
        raise _ticket_expired()
    link = db.query(PkLoginLink).filter(
        PkLoginLink.client_id == client.id, PkLoginLink.app_user_id == ticket.app_user_id
    ).first()
    person = db.get(PkUser, link.person_id) if link else None
    if not person:
        raise PasskeyError("invalid_challenge", "Start again from the app", 400)

    service = _login_service(db)
    credential = service.finish_registration(person.external_user_id, body.challenge_id, body.credential,
                                             body.friendly_name, **_client_info(request))
    ticket.consumed_at = func.now()
    now = _now()
    session_raw = _remember_for_sso(db, client, person.id, now)
    url = _issue_code(db, client, person.id, ticket.app_user_id, req, now)
    db.commit()

    response = JSONResponse({"redirect": url, "credential": credential})
    _set_session_cookie(response, session_raw)
    return response


@router.post("/oidc/link/options")
def link_options(body: PageRequest, db: Session = Depends(get_db)):
    """"I already have a Fanam passkey": sign in with it to link this app account."""
    req = _read_request(body.req, "create")
    client = _client_for_request(db, req)
    if not _valid_ticket(db, client, ticket_id=req.get("ticket")):
        raise _ticket_expired()
    return _login_service(db).begin_authentication()


@router.post("/oidc/link/verify")
def link_verify(body: PageCredential, request: Request, db: Session = Depends(get_db)):
    """Links the app account named in the ticket to the person whose existing
    passkey was just used. One account per person per app, both ways."""
    req = _read_request(body.req, "create")
    client = _client_for_request(db, req)
    ticket = _valid_ticket(db, client, ticket_id=req.get("ticket"))
    if not ticket:
        raise _ticket_expired()

    service = _login_service(db)
    signed_in = service.finish_authentication(body.challenge_id, body.credential, **_client_info(request))
    person = service._find_user(signed_in.external_user_id)

    account_link = db.query(PkLoginLink).filter(
        PkLoginLink.client_id == client.id, PkLoginLink.app_user_id == ticket.app_user_id
    ).first()
    person_link = _link(db, client, person.id)
    if person_link and person_link.app_user_id != ticket.app_user_id:
        raise PasskeyError("person_linked_elsewhere",
                           f"Your passkey is already linked to a different {client.name} account.", 409)
    if account_link and account_link.person_id != person.id:
        # The account was set up earlier with another passkey owner (e.g. a passkey made on another
        # device before the person had one for every app). The app vouches that its signed-in user owns
        # this account (ticket) and the passkey proves who they are, so move the account to this passkey.
        # The earlier owner's passkeys no longer sign in to this account.
        service._audit("login_link_moved", user_id=person.id, detail={
            "client_id": client.client_id, "app_user_id": ticket.app_user_id,
            "from_person": str(account_link.person_id)}, **_client_info(request))
        account_link.person_id = person.id
    elif not account_link:
        db.add(PkLoginLink(person_id=person.id, client_id=client.id, app_user_id=ticket.app_user_id))

    ticket.consumed_at = func.now()
    now = _now()
    session_raw = _remember_for_sso(db, client, person.id, now)
    url = _issue_code(db, client, person.id, ticket.app_user_id, req, now)
    try:
        db.commit()
    except IntegrityError:  # linked by another tab a moment ago
        db.rollback()
        raise PasskeyError("account_linked_elsewhere", "This account was just linked. Try signing in.", 409)

    response = JSONResponse({"redirect": url, "linked": True})
    _set_session_cookie(response, session_raw)
    return response


# ── App backends ────────────────────────────────────────────────────────────

def _pkce_matches(verifier: str, challenge: str) -> bool:
    if not 43 <= len(verifier or "") <= 128:
        return False
    digest = hashlib.sha256(verifier.encode()).digest()
    expected = base64.urlsafe_b64encode(digest).decode().rstrip("=")
    return hmac.compare_digest(expected, challenge)


@router.post("/oidc/token")
async def token(request: Request, db: Session = Depends(get_db)):
    form = {k: v[0] for k, v in parse_qs((await request.body()).decode()).items()}
    client = _authenticate_client(db, request, form.get("client_id"), form.get("client_secret"))
    if form.get("grant_type") != "authorization_code":
        raise OAuthError("unsupported_grant_type", "Only authorization_code is supported")

    # Atomic single use: a code works once, even if two requests race.
    row = db.execute(
        update(PkLoginCode)
        .where(PkLoginCode.code_hash == _hash(form.get("code", "")),
               PkLoginCode.consumed_at.is_(None),
               PkLoginCode.expires_at > func.now())
        .values(consumed_at=func.now())
        .returning(PkLoginCode)
        .execution_options(synchronize_session=False)
    ).scalar_one_or_none()
    db.commit()
    if (not row or row.client_id != client.id or row.redirect_uri != form.get("redirect_uri")
            or not _pkce_matches(form.get("code_verifier", ""), row.code_challenge)):
        raise OAuthError("invalid_grant", "The code is invalid, expired or already used")

    now = _now()
    claims = {
        "iss": ISSUER,
        "aud": client.client_id,
        "sub": str(row.person_id),
        "app_user": row.app_user_id,  # the person's account in this app, e.g. "user:42"
        "auth_time": int(row.auth_time.timestamp()),
        "amr": ["hwk", "user"],       # possession of a device key + user verification
        "iat": now,
        "exp": now + timedelta(seconds=ID_TOKEN_TTL_SECONDS),
        "jti": str(uuid.uuid4()),
    }
    if row.nonce:
        claims["nonce"] = row.nonce
    return JSONResponse(
        {"access_token": secrets.token_urlsafe(32), "token_type": "Bearer",
         "expires_in": ID_TOKEN_TTL_SECONDS, "scope": "openid", "id_token": sign_jwt(claims, "JWT")},
        headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
    )


class TicketRequest(BaseModel):
    app_user_id: str = Field(min_length=1, max_length=255)
    username: str = Field(min_length=1, max_length=255)
    display_name: Optional[str] = Field(default=None, max_length=255)
    client_id: Optional[str] = None
    client_secret: Optional[str] = None


@router.post("/oidc/link-tickets")
def create_ticket(body: TicketRequest, request: Request, db: Session = Depends(get_db)):
    """The app's backend vouches for its signed-in user; the ticket lets the
    login page create a passkey for exactly that account, once, within minutes."""
    client = _authenticate_client(db, request, body.client_id, body.client_secret)
    raw = secrets.token_urlsafe(32)
    db.add(PkLoginTicket(
        ticket_hash=_hash(raw), client_id=client.id, app_user_id=body.app_user_id,
        username=body.username, display_name=body.display_name or body.username,
        expires_at=_now() + timedelta(seconds=LOGIN_TICKET_TTL_SECONDS),
    ))
    db.commit()
    return JSONResponse({"ticket": raw, "expires_in": LOGIN_TICKET_TTL_SECONDS},
                        headers={"Cache-Control": "no-store"})


# ── Sign-out and assets ─────────────────────────────────────────────────────

@router.get("/oidc/logout")
def logout(request: Request, db: Session = Depends(get_db), client_id: str = "",
           post_logout_redirect_uri: str = "", state: str = ""):
    # Ends only a single sign-on session (apps that opted in). An app without single
    # sign-on has nothing here to end: its own Log Out already signed it out alone.
    session = active_session(db, request)
    if session:
        session.revoked_at = func.now()
        db.commit()
    client = _find_client(db, client_id)
    if client and post_logout_redirect_uri in (client.post_logout_redirect_uris or []):
        response = RedirectResponse(_with_params(post_logout_redirect_uri, {"state": state}), 302)
    else:
        response = render_message("You're signed out", "You can close this page.")
    response.delete_cookie(LOGIN_COOKIE_NAME, path="/")
    return response


@router.get("/oidc/assets/webauthn.js", include_in_schema=False)
def webauthn_script():
    return FileResponse(ASSETS_DIR / "simplewebauthn-browser.umd.min.js", media_type="text/javascript",
                        headers={"Cache-Control": "public, max-age=86400"})
