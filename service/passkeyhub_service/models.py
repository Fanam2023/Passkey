# passkeyhub_service/models.py
#
# ORM mapping of the PasskeyHub tables. schema.sql is the source of truth
# for the DDL (db.create_schema runs it); keep these mappings in sync with it.

import uuid

from sqlalchemy import (
    BigInteger, Boolean, Column, DateTime, ForeignKey, Index, LargeBinary, String,
    Text, UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import ARRAY, JSONB, UUID
from sqlalchemy.orm import declarative_base, relationship
from sqlalchemy.sql import func

Base = declarative_base()

_APPLICATION_FK = "pk_applications.id"
_USER_FK = "pk_users.id"


class PkApplication(Base):
    """One row per application that uses the passkey service. rp_id must be the
    application's domain (or a registrable suffix of it); allowed_origins lists
    every origin a ceremony may come from (web origins, and android:apk-key-hash
    origins for native Android apps)."""
    __tablename__ = "pk_applications"

    id              = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    app_key         = Column(String(64), unique=True, nullable=False)
    name            = Column(String(255), nullable=False)
    rp_id           = Column(String(255), nullable=False)
    rp_name         = Column(String(255), nullable=False)
    allowed_origins = Column(ARRAY(Text), nullable=False)
    is_active       = Column(Boolean, nullable=False, default=True)
    created_at      = Column(DateTime(timezone=True), nullable=False, server_default=func.now())
    updated_at      = Column(DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now())

    # How to recognise the app's logged-in users -- see schema.sql.
    token_mode              = Column(String(16), nullable=False, default="introspection")
    token_introspection_url = Column(Text, nullable=True)
    token_jwks_url          = Column(Text, nullable=True)
    token_hs256_secret      = Column(Text, nullable=True)
    token_issuer            = Column(Text, nullable=True)
    token_audience          = Column(Text, nullable=True)
    user_id_template        = Column(String(255), nullable=False, default="{sub}")
    username_claim          = Column(String(64), nullable=True)
    display_name_claim      = Column(String(64), nullable=True)
    token_claims_path       = Column(String(128), nullable=True)


class PkUser(Base):
    """Maps an application's own user to a passkey identity. external_user_id is
    opaque to this service -- whatever uniquely identifies the user inside that
    application. user_handle is random and is what the authenticator stores, so
    the application's real identifier never leaves the server."""
    __tablename__ = "pk_users"
    __table_args__ = (
        UniqueConstraint("application_id", "external_user_id", name="uq_pk_users_app_external"),
        UniqueConstraint("application_id", "user_handle", name="uq_pk_users_app_handle"),
    )

    id               = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    application_id   = Column(UUID(as_uuid=True), ForeignKey(_APPLICATION_FK, ondelete="CASCADE"), nullable=False)
    external_user_id = Column(String(255), nullable=False)
    user_handle      = Column(LargeBinary, nullable=False)
    username         = Column(String(255), nullable=False)
    display_name     = Column(String(255), nullable=False)
    attributes       = Column(JSONB, nullable=False, default=dict)
    created_at       = Column(DateTime(timezone=True), nullable=False, server_default=func.now())

    credentials = relationship("PkCredential", back_populates="user")


class PkCredential(Base):
    """A registered passkey. credential_id is unique per application; revoked
    credentials are kept (revoked_at set) for the audit trail."""
    __tablename__ = "pk_credentials"
    __table_args__ = (
        UniqueConstraint("application_id", "credential_id", name="uq_pk_credentials_app_credential"),
        Index("ix_pk_credentials_user_id", "user_id"),
    )

    id             = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    application_id = Column(UUID(as_uuid=True), ForeignKey(_APPLICATION_FK, ondelete="CASCADE"), nullable=False)
    user_id        = Column(UUID(as_uuid=True), ForeignKey(_USER_FK,ondelete="CASCADE"), nullable=False)
    credential_id  = Column(LargeBinary, nullable=False)
    public_key     = Column(LargeBinary, nullable=False)
    sign_count     = Column(BigInteger, nullable=False, default=0)
    transports     = Column(ARRAY(Text), nullable=False, default=list)
    aaguid         = Column(String(36), nullable=True)
    device_type    = Column(String(32), nullable=True)   # single_device / multi_device
    backed_up      = Column(Boolean, nullable=False, default=False)
    friendly_name  = Column(String(255), nullable=True)
    created_at     = Column(DateTime(timezone=True), nullable=False, server_default=func.now())
    last_used_at   = Column(DateTime(timezone=True), nullable=True)
    revoked_at     = Column(DateTime(timezone=True), nullable=True)

    user = relationship("PkUser", back_populates="credentials")


class PkChallenge(Base):
    """A one-time WebAuthn challenge. Replaces a server-side session: the client
    gets challenge_id with the options and sends it back with the response.
    user_id is set for registration and NULL for (usernameless) login."""
    __tablename__ = "pk_challenges"
    __table_args__ = (Index("ix_pk_challenges_expires_at", "expires_at"),)

    id             = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    application_id = Column(UUID(as_uuid=True), ForeignKey(_APPLICATION_FK, ondelete="CASCADE"), nullable=False)
    user_id        = Column(UUID(as_uuid=True), ForeignKey(_USER_FK,ondelete="CASCADE"), nullable=True)
    ceremony       = Column(String(16), nullable=False)  # registration / authentication
    challenge      = Column(LargeBinary, nullable=False)
    created_at     = Column(DateTime(timezone=True), nullable=False, server_default=func.now())
    expires_at     = Column(DateTime(timezone=True), nullable=False)
    consumed_at    = Column(DateTime(timezone=True), nullable=True)


class PkLoginClient(Base):
    """An app that sends its users to the common login page (OpenID Connect client)."""
    __tablename__ = "pk_login_clients"

    id                        = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    client_id                 = Column(String(64), unique=True, nullable=False)
    name                      = Column(String(255), nullable=False)
    client_secret_hash        = Column(String(64), nullable=False)
    redirect_uris             = Column(ARRAY(Text), nullable=False)
    post_logout_redirect_uris = Column(ARRAY(Text), nullable=False, default=list)
    single_sign_on            = Column(Boolean, nullable=False, default=False)
    is_active                 = Column(Boolean, nullable=False, default=True)
    created_at                = Column(DateTime(timezone=True), nullable=False, server_default=func.now())
    updated_at                = Column(DateTime(timezone=True), nullable=False, server_default=func.now(),
                                       onupdate=func.now())


class PkLoginLink(Base):
    """Which account a person (a pk_users row of the login application) is in one app."""
    __tablename__ = "pk_login_links"
    __table_args__ = (
        UniqueConstraint("client_id", "app_user_id", name="uq_pk_login_links_client_app_user"),
        UniqueConstraint("client_id", "person_id", name="uq_pk_login_links_client_person"),
    )

    id          = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    person_id   = Column(UUID(as_uuid=True), ForeignKey(_USER_FK, ondelete="CASCADE"), nullable=False)
    client_id   = Column(UUID(as_uuid=True), ForeignKey("pk_login_clients.id", ondelete="CASCADE"), nullable=False)
    app_user_id = Column(String(255), nullable=False)
    created_at  = Column(DateTime(timezone=True), nullable=False, server_default=func.now())


class PkLoginTicket(Base):
    __tablename__ = "pk_login_tickets"

    id           = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    ticket_hash  = Column(String(64), unique=True, nullable=False)
    client_id    = Column(UUID(as_uuid=True), ForeignKey("pk_login_clients.id", ondelete="CASCADE"), nullable=False)
    app_user_id  = Column(String(255), nullable=False)
    username     = Column(String(255), nullable=False)
    display_name = Column(String(255), nullable=False)
    created_at   = Column(DateTime(timezone=True), nullable=False, server_default=func.now())
    expires_at   = Column(DateTime(timezone=True), nullable=False)
    consumed_at  = Column(DateTime(timezone=True), nullable=True)


class PkLoginCode(Base):
    __tablename__ = "pk_login_codes"

    id             = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    code_hash      = Column(String(64), unique=True, nullable=False)
    client_id      = Column(UUID(as_uuid=True), ForeignKey("pk_login_clients.id", ondelete="CASCADE"), nullable=False)
    person_id      = Column(UUID(as_uuid=True), ForeignKey(_USER_FK, ondelete="CASCADE"), nullable=False)
    app_user_id    = Column(String(255), nullable=False)
    redirect_uri   = Column(Text, nullable=False)
    code_challenge = Column(String(128), nullable=False)
    nonce          = Column(String(255), nullable=True)
    auth_time      = Column(DateTime(timezone=True), nullable=False)
    created_at     = Column(DateTime(timezone=True), nullable=False, server_default=func.now())
    expires_at     = Column(DateTime(timezone=True), nullable=False)
    consumed_at    = Column(DateTime(timezone=True), nullable=True)


class PkLoginSession(Base):
    __tablename__ = "pk_login_sessions"

    id           = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    session_hash = Column(String(64), unique=True, nullable=False)
    person_id    = Column(UUID(as_uuid=True), ForeignKey(_USER_FK, ondelete="CASCADE"), nullable=False)
    purpose      = Column(String(16), nullable=False, default="sso")  # sso / account
    auth_time    = Column(DateTime(timezone=True), nullable=False)
    created_at   = Column(DateTime(timezone=True), nullable=False, server_default=func.now())
    expires_at   = Column(DateTime(timezone=True), nullable=False)
    revoked_at   = Column(DateTime(timezone=True), nullable=True)


class PkAuditEvent(Base):
    __tablename__ = "pk_audit_events"
    __table_args__ = (Index("ix_pk_audit_events_app_created", "application_id", "created_at"),)

    id             = Column(BigInteger, primary_key=True, autoincrement=True)
    application_id = Column(UUID(as_uuid=True), ForeignKey(_APPLICATION_FK, ondelete="CASCADE"), nullable=False)
    user_id        = Column(UUID(as_uuid=True), ForeignKey(_USER_FK,ondelete="SET NULL"), nullable=True)
    credential_id  = Column(UUID(as_uuid=True), ForeignKey("pk_credentials.id", ondelete="SET NULL"), nullable=True)
    event          = Column(String(64), nullable=False)
    ip             = Column(String(64), nullable=True)
    user_agent     = Column(Text, nullable=True)
    detail         = Column(JSONB, nullable=False, default=dict)
    created_at     = Column(DateTime(timezone=True), nullable=False, server_default=func.now())
