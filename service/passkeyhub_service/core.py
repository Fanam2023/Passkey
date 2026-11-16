# passkeyhub_service/core.py
#
# PasskeyService: the four WebAuthn ceremony steps plus credential management,
# for one application (pk_applications row) at a time. Application-agnostic --
# callers identify users only by their own opaque external_user_id, and the
# service never decides who a user *is*: for registration the caller must have
# already authenticated the user; for login the service returns which
# external_user_id the passkey belongs to and the caller issues its own
# session/tokens.

import json
import secrets
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

from sqlalchemy import func, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from webauthn import (
    base64url_to_bytes,
    generate_authentication_options,
    generate_registration_options,
    options_to_json,
    verify_authentication_response,
    verify_registration_response,
)
from webauthn.helpers.exceptions import WebAuthnException
from webauthn.helpers.structs import (
    AttestationConveyancePreference,
    AuthenticatorSelectionCriteria,
    AuthenticatorTransport,
    PublicKeyCredentialDescriptor,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)

from passkeyhub_service.config import CEREMONY_TIMEOUT_MS, CHALLENGE_TTL_SECONDS
from passkeyhub_service.models import PkApplication, PkAuditEvent, PkChallenge, PkCredential, PkUser

CEREMONY_REGISTRATION = "registration"
CEREMONY_AUTHENTICATION = "authentication"

_VALID_TRANSPORTS = {t.value for t in AuthenticatorTransport}


class PasskeyError(Exception):
    """A client-facing failure. `code` is stable and machine-readable;
    `status_code` is the HTTP status an adapter should map it to. Messages are
    deliberately generic where detail would help an attacker (e.g. unknown vs
    revoked credential both read the same)."""

    def __init__(self, code: str, message: str, status_code: int = 400):
        super().__init__(message)
        self.code = code
        self.message = message
        self.status_code = status_code


@dataclass
class AuthenticatedUser:
    """Result of a successful passkey login: who it was, in the application's
    own terms. The caller maps external_user_id back to its user and issues
    its own session/tokens."""
    external_user_id: str
    username: str
    attributes: dict = field(default_factory=dict)
    credential_id: Optional[uuid.UUID] = None


def _credential_summary(cred: PkCredential) -> dict:
    return {
        "id": str(cred.id),
        "friendly_name": cred.friendly_name,
        "device_type": cred.device_type,
        "backed_up": cred.backed_up,
        "transports": list(cred.transports or []),
        "aaguid": cred.aaguid,
        "created_at": cred.created_at.strftime("%Y-%m-%dT%H:%M:%SZ") if cred.created_at else None,
        "last_used_at": cred.last_used_at.strftime("%Y-%m-%dT%H:%M:%SZ") if cred.last_used_at else None,
    }


def _parse_uuid(value: Any) -> Optional[uuid.UUID]:
    try:
        return uuid.UUID(str(value))
    except (ValueError, TypeError):
        return None


class PasskeyService:
    def __init__(self, db: Session, app_key: str):
        self.db = db
        self.app = db.query(PkApplication).filter(
            PkApplication.app_key == app_key,
            PkApplication.is_active.is_(True),
        ).first()
        if not self.app:
            # Unknown or disabled app_key: the app must be registered first
            # (python -m passkeyhub_service.admin register-app ...).
            raise PasskeyError("unknown_application",
                               f"No active PasskeyHub application '{app_key}'", 404)

    # ── Registration ─────────────────────────────────────────────────────────

    def begin_registration(self, external_user_id: str, username: str,
                           display_name: Optional[str] = None,
                           attributes: Optional[dict] = None) -> dict:
        """Starts registering a passkey for a user the CALLER has already
        authenticated. Returns {"challenge_id", "options"}; `options` is the
        JSON form for navigator.credentials.create() / startRegistration()."""
        user = self._get_or_create_user(external_user_id, username, display_name or username, attributes or {})

        # Don't let the same authenticator register twice for this user.
        exclude = [
            PublicKeyCredentialDescriptor(
                id=c.credential_id,
                transports=[AuthenticatorTransport(t) for t in (c.transports or []) if t in _VALID_TRANSPORTS],
            )
            for c in self._active_credentials(user)
        ]

        options = generate_registration_options(
            rp_id=self.app.rp_id,
            rp_name=self.app.rp_name,
            user_id=user.user_handle,
            user_name=user.username,
            user_display_name=user.display_name,
            timeout=CEREMONY_TIMEOUT_MS,
            attestation=AttestationConveyancePreference.NONE,
            authenticator_selection=AuthenticatorSelectionCriteria(
                # Required, not preferred: login is usernameless, so a
                # non-discoverable credential would be unusable at login.
                resident_key=ResidentKeyRequirement.REQUIRED,
                user_verification=UserVerificationRequirement.REQUIRED,
            ),
            exclude_credentials=exclude,
        )

        challenge = self._store_challenge(CEREMONY_REGISTRATION, options.challenge, user.id)
        self.db.commit()
        return {"challenge_id": str(challenge.id), "options": json.loads(options_to_json(options))}

    def finish_registration(self, external_user_id: str, challenge_id: str, credential: dict,
                            friendly_name: Optional[str] = None,
                            ip: Optional[str] = None, user_agent: Optional[str] = None) -> dict:
        """Verifies the authenticator's attestation and stores the credential.
        The challenge must have been issued to this same external_user_id, so a
        challenge obtained by one user can't be completed as another."""
        user = self._find_user(external_user_id)
        challenge = self._consume_challenge(challenge_id, CEREMONY_REGISTRATION)

        if not user or challenge.user_id != user.id:
            self._audit("registration_failed", user_id=user.id if user else None, ip=ip, user_agent=user_agent,
                        detail={"reason": "challenge_user_mismatch"})
            self.db.commit()
            raise PasskeyError("invalid_challenge", "Challenge is invalid, expired, or already used", 400)

        try:
            verified = verify_registration_response(
                credential=credential,
                expected_challenge=challenge.challenge,
                expected_rp_id=self.app.rp_id,
                expected_origin=list(self.app.allowed_origins),
                require_user_verification=True,
            )
        except (WebAuthnException, KeyError, ValueError, TypeError) as exc:
            self._audit("registration_failed", user_id=user.id, ip=ip, user_agent=user_agent,
                        detail={"reason": "verification_failed", "error": str(exc)[:500]})
            self.db.commit()
            raise PasskeyError("verification_failed", "Passkey registration could not be verified", 400)

        existing = self.db.query(PkCredential).filter(
            PkCredential.application_id == self.app.id,
            PkCredential.credential_id == verified.credential_id,
        ).first()
        if existing:
            self._audit("registration_failed", user_id=user.id, ip=ip, user_agent=user_agent,
                        detail={"reason": "credential_already_registered"})
            self.db.commit()
            raise PasskeyError("credential_exists", "This passkey is already registered", 409)

        response = credential.get("response") or {}
        transports = [t for t in (response.get("transports") or []) if t in _VALID_TRANSPORTS]

        cred = PkCredential(
            application_id=self.app.id,
            user_id=user.id,
            credential_id=verified.credential_id,
            public_key=verified.credential_public_key,
            sign_count=verified.sign_count,
            transports=transports,
            aaguid=verified.aaguid,
            device_type=verified.credential_device_type.value,
            backed_up=verified.credential_backed_up,
            friendly_name=(friendly_name or "").strip()[:255] or None,
        )
        self.db.add(cred)
        self.db.flush()
        self._audit("registration_succeeded", user_id=user.id, credential_id=cred.id, ip=ip, user_agent=user_agent)
        self.db.commit()
        self.db.refresh(cred)
        return _credential_summary(cred)

    # ── Authentication (usernameless) ───────────────────────────────────────

    def begin_authentication(self) -> dict:
        """Starts a usernameless login: no user is named, the authenticator
        offers whichever discoverable credential it holds for this RP."""
        options = generate_authentication_options(
            rp_id=self.app.rp_id,
            timeout=CEREMONY_TIMEOUT_MS,
            allow_credentials=[],
            user_verification=UserVerificationRequirement.REQUIRED,
        )
        challenge = self._store_challenge(CEREMONY_AUTHENTICATION, options.challenge, None)
        self.db.commit()
        return {"challenge_id": str(challenge.id), "options": json.loads(options_to_json(options))}

    def finish_authentication(self, challenge_id: str, credential: dict,
                              ip: Optional[str] = None, user_agent: Optional[str] = None) -> AuthenticatedUser:
        """Verifies the assertion. The user is identified by the credential
        itself -- nothing the client claims about identity is trusted."""
        challenge = self._consume_challenge(challenge_id, CEREMONY_AUTHENTICATION)

        def fail(reason: str, user_id=None, credential_pk=None, error: Optional[str] = None):
            detail = {"reason": reason}
            if error:
                detail["error"] = error[:500]
            self._audit("authentication_failed", user_id=user_id, credential_id=credential_pk,
                        ip=ip, user_agent=user_agent, detail=detail)
            self.db.commit()
            # One message for every failure, so a caller can't probe which
            # credentials exist or were revoked.
            return PasskeyError("authentication_failed", "Passkey sign-in failed", 401)

        try:
            raw_id = base64url_to_bytes(credential["rawId"])
        except (KeyError, TypeError, ValueError):
            raise fail("malformed_credential")

        cred = self.db.query(PkCredential).filter(
            PkCredential.application_id == self.app.id,
            PkCredential.credential_id == raw_id,
        ).first()
        if not cred:
            raise fail("unknown_credential")
        if cred.revoked_at is not None:
            raise fail("revoked_credential", user_id=cred.user_id, credential_pk=cred.id)

        user = cred.user

        # Usernameless flow: the user wasn't identified before the ceremony, so
        # the spec requires userHandle to be present and to match the
        # credential's owner.
        user_handle = (credential.get("response") or {}).get("userHandle")
        try:
            handle_ok = bool(user_handle) and base64url_to_bytes(user_handle) == user.user_handle
        except (TypeError, ValueError):
            handle_ok = False
        if not handle_ok:
            raise fail("user_handle_mismatch", user_id=user.id, credential_pk=cred.id)

        try:
            verified = verify_authentication_response(
                credential=credential,
                expected_challenge=challenge.challenge,
                expected_rp_id=self.app.rp_id,
                expected_origin=list(self.app.allowed_origins),
                credential_public_key=cred.public_key,
                credential_current_sign_count=cred.sign_count,  # regression => possible cloned authenticator
                require_user_verification=True,
            )
        except (WebAuthnException, KeyError, ValueError, TypeError) as exc:
            raise fail("verification_failed", user_id=user.id, credential_pk=cred.id, error=str(exc))

        cred.sign_count = verified.new_sign_count
        cred.backed_up = verified.credential_backed_up
        cred.last_used_at = datetime.now(timezone.utc)
        self._audit("authentication_succeeded", user_id=user.id, credential_id=cred.id, ip=ip, user_agent=user_agent)
        self.db.commit()

        return AuthenticatedUser(
            external_user_id=user.external_user_id,
            username=user.username,
            attributes=dict(user.attributes or {}),
            credential_id=cred.id,
        )

    # ── Credential management ────────────────────────────────────────────────

    def list_credentials(self, external_user_id: str) -> list:
        user = self._find_user(external_user_id)
        if not user:
            return []
        return [_credential_summary(c) for c in self._active_credentials(user)]

    def revoke_credential(self, external_user_id: str, credential_pk: str,
                          ip: Optional[str] = None, user_agent: Optional[str] = None) -> None:
        """Revokes one of the user's own passkeys. Another user's credential
        reads as not found, same as a nonexistent one."""
        user = self._find_user(external_user_id)
        cred_uuid = _parse_uuid(credential_pk)
        cred = None
        if user and cred_uuid:
            cred = self.db.query(PkCredential).filter(
                PkCredential.id == cred_uuid,
                PkCredential.user_id == user.id,
                PkCredential.revoked_at.is_(None),
            ).first()
        if not cred:
            raise PasskeyError("credential_not_found", "Passkey not found", 404)

        cred.revoked_at = datetime.now(timezone.utc)
        self._audit("credential_revoked", user_id=user.id, credential_id=cred.id, ip=ip, user_agent=user_agent)
        self.db.commit()

    # ── Internals ────────────────────────────────────────────────────────────

    def _find_user(self, external_user_id: str) -> Optional[PkUser]:
        return self.db.query(PkUser).filter(
            PkUser.application_id == self.app.id,
            PkUser.external_user_id == external_user_id,
        ).first()

    def _get_or_create_user(self, external_user_id: str, username: str, display_name: str,
                            attributes: dict) -> PkUser:
        user = self._find_user(external_user_id)
        if user:
            # Keep display data current; user_handle never changes once issued
            # (existing passkeys on devices are bound to it).
            user.username = username
            user.display_name = display_name
            user.attributes = attributes
            return user

        user = PkUser(
            application_id=self.app.id,
            external_user_id=external_user_id,
            user_handle=secrets.token_bytes(32),
            username=username,
            display_name=display_name,
            attributes=attributes,
        )
        self.db.add(user)
        try:
            self.db.flush()
        except IntegrityError:
            # Concurrent first registration for the same user -- use the winner's row.
            self.db.rollback()
            user = self._find_user(external_user_id)
            if not user:
                raise
        return user

    def _active_credentials(self, user: PkUser) -> list:
        return self.db.query(PkCredential).filter(
            PkCredential.user_id == user.id,
            PkCredential.revoked_at.is_(None),
        ).order_by(PkCredential.created_at).all()

    def _store_challenge(self, ceremony: str, challenge: bytes, user_id: Optional[uuid.UUID]) -> PkChallenge:
        row = PkChallenge(
            application_id=self.app.id,
            user_id=user_id,
            ceremony=ceremony,
            challenge=challenge,
            expires_at=datetime.now(timezone.utc) + timedelta(seconds=CHALLENGE_TTL_SECONDS),
        )
        self.db.add(row)
        self.db.flush()
        return row

    def _consume_challenge(self, challenge_id: str, ceremony: str) -> PkChallenge:
        """Atomically marks the challenge used and returns it. A single UPDATE
        ... WHERE consumed_at IS NULL means two concurrent requests can't both
        use one challenge. Consumed before verification, so a failed attempt
        also burns it."""
        challenge_uuid = _parse_uuid(challenge_id)
        row = None
        if challenge_uuid:
            row = self.db.execute(
                update(PkChallenge)
                .where(
                    PkChallenge.id == challenge_uuid,
                    PkChallenge.application_id == self.app.id,
                    PkChallenge.ceremony == ceremony,
                    PkChallenge.consumed_at.is_(None),
                    PkChallenge.expires_at > func.now(),
                )
                .values(consumed_at=func.now())
                .returning(PkChallenge)
                .execution_options(synchronize_session=False)
            ).scalar_one_or_none()
            self.db.commit()
        if not row:
            raise PasskeyError("invalid_challenge", "Challenge is invalid, expired, or already used", 400)
        return row

    def _audit(self, event: str, user_id=None, credential_id=None, ip=None, user_agent=None, detail=None) -> None:
        self.db.add(PkAuditEvent(
            application_id=self.app.id,
            user_id=user_id,
            credential_id=credential_id,
            event=event,
            ip=ip,
            user_agent=(user_agent or None) and user_agent[:1000],
            detail=detail or {},
        ))
