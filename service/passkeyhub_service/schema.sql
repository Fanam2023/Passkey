-- passkeyhub_service/schema.sql
--
-- PasskeyHub store, shared by any number of applications. PostgreSQL 13+
-- (gen_random_uuid is built in). Idempotent: safe to run on a new database
-- and to upgrade an existing one (see the ALTER TABLE block below).
--
-- Nothing here is application-specific: each application maps its own users
-- to an opaque external_user_id and keeps any extra context in attributes.

CREATE TABLE IF NOT EXISTS pk_applications (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    app_key         VARCHAR(64)  NOT NULL UNIQUE,         -- e.g. 'rovian'
    name            VARCHAR(255) NOT NULL,
    rp_id           VARCHAR(255) NOT NULL,                -- WebAuthn relying party ID (domain)
    rp_name         VARCHAR(255) NOT NULL,
    allowed_origins TEXT[]       NOT NULL,                -- https://app.example.com, android:apk-key-hash:...
    is_active       BOOLEAN      NOT NULL DEFAULT TRUE,
    created_at      TIMESTAMPTZ  NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ  NOT NULL DEFAULT now()
);

-- How PasskeyHub recognises an application's logged-in user (registration and
-- passkey management send the app's own access token):
--   token_mode = 'introspection'  call token_introspection_url with the token; it returns the claims (JSON)
--              = 'hs256'          verify the token locally with token_hs256_secret
--              = 'jwks'           verify the token locally with the keys at token_jwks_url
-- user_id_template builds external_user_id from the claims, e.g. '{sub}' or
-- '{account_type}:{identifier}'. The claims it names are kept as attributes and
-- handed back to the app's backend after a passkey sign-in.
ALTER TABLE pk_applications ADD COLUMN IF NOT EXISTS token_mode              VARCHAR(16)  NOT NULL DEFAULT 'introspection';
ALTER TABLE pk_applications ADD COLUMN IF NOT EXISTS token_introspection_url TEXT;
ALTER TABLE pk_applications ADD COLUMN IF NOT EXISTS token_jwks_url          TEXT;
ALTER TABLE pk_applications ADD COLUMN IF NOT EXISTS token_hs256_secret      TEXT;
ALTER TABLE pk_applications ADD COLUMN IF NOT EXISTS token_issuer            TEXT;
ALTER TABLE pk_applications ADD COLUMN IF NOT EXISTS token_audience          TEXT;
ALTER TABLE pk_applications ADD COLUMN IF NOT EXISTS user_id_template        VARCHAR(255) NOT NULL DEFAULT '{sub}';
ALTER TABLE pk_applications ADD COLUMN IF NOT EXISTS username_claim          VARCHAR(64);
ALTER TABLE pk_applications ADD COLUMN IF NOT EXISTS display_name_claim      VARCHAR(64);
-- Introspection only: where the claims sit in the response, e.g. 'result' for
-- {"status_code": 200, "result": {...}}. Dotted for deeper nesting. NULL = top level.
ALTER TABLE pk_applications ADD COLUMN IF NOT EXISTS token_claims_path       VARCHAR(128);

CREATE TABLE IF NOT EXISTS pk_users (
    id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    application_id   UUID         NOT NULL REFERENCES pk_applications(id) ON DELETE CASCADE,
    external_user_id VARCHAR(255) NOT NULL,               -- the application's own user key (opaque here)
    user_handle      BYTEA        NOT NULL,               -- random; what the authenticator stores
    username         VARCHAR(255) NOT NULL,
    display_name     VARCHAR(255) NOT NULL,
    attributes       JSONB        NOT NULL DEFAULT '{}',  -- application-defined context
    created_at       TIMESTAMPTZ  NOT NULL DEFAULT now(),
    CONSTRAINT uq_pk_users_app_external UNIQUE (application_id, external_user_id),
    CONSTRAINT uq_pk_users_app_handle   UNIQUE (application_id, user_handle)
);

CREATE TABLE IF NOT EXISTS pk_credentials (
    id             UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    application_id UUID        NOT NULL REFERENCES pk_applications(id) ON DELETE CASCADE,
    user_id        UUID        NOT NULL REFERENCES pk_users(id) ON DELETE CASCADE,
    credential_id  BYTEA       NOT NULL,
    public_key     BYTEA       NOT NULL,                  -- COSE-encoded
    sign_count     BIGINT      NOT NULL DEFAULT 0,
    transports     TEXT[]      NOT NULL DEFAULT '{}',
    aaguid         VARCHAR(36),
    device_type    VARCHAR(32),                           -- single_device / multi_device
    backed_up      BOOLEAN     NOT NULL DEFAULT FALSE,
    friendly_name  VARCHAR(255),
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_used_at   TIMESTAMPTZ,
    revoked_at     TIMESTAMPTZ,
    CONSTRAINT uq_pk_credentials_app_credential UNIQUE (application_id, credential_id)
);
CREATE INDEX IF NOT EXISTS ix_pk_credentials_user_id ON pk_credentials (user_id);

CREATE TABLE IF NOT EXISTS pk_challenges (
    id             UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    application_id UUID        NOT NULL REFERENCES pk_applications(id) ON DELETE CASCADE,
    user_id        UUID        REFERENCES pk_users(id) ON DELETE CASCADE,  -- NULL for usernameless login
    ceremony       VARCHAR(16) NOT NULL,                  -- registration / authentication
    challenge      BYTEA       NOT NULL,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at     TIMESTAMPTZ NOT NULL,
    consumed_at    TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS ix_pk_challenges_expires_at ON pk_challenges (expires_at);

CREATE TABLE IF NOT EXISTS pk_audit_events (
    id             BIGSERIAL PRIMARY KEY,
    application_id UUID        NOT NULL REFERENCES pk_applications(id) ON DELETE CASCADE,
    user_id        UUID        REFERENCES pk_users(id) ON DELETE SET NULL,
    credential_id  UUID        REFERENCES pk_credentials(id) ON DELETE SET NULL,
    event          VARCHAR(64) NOT NULL,
    ip             VARCHAR(64),
    user_agent     TEXT,
    detail         JSONB       NOT NULL DEFAULT '{}',
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS ix_pk_audit_events_app_created ON pk_audit_events (application_id, created_at);

-- ── Common login page (OpenID Connect provider) ────────────────────────────
-- The login page's passkeys live in an ordinary pk_applications row (the
-- "login application", PASSKEYHUB_LOGIN_APP_KEY). Each of its pk_users rows is
-- one PERSON; pk_login_links says which account that person is in each app.

-- Apps that send their users to the login page (OpenID Connect clients).
CREATE TABLE IF NOT EXISTS pk_login_clients (
    id                        UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    client_id                 VARCHAR(64)  NOT NULL UNIQUE,   -- e.g. 'fanam-pay'
    name                      VARCHAR(255) NOT NULL,
    client_secret_hash        VARCHAR(64)  NOT NULL,          -- sha256 hex; the secret itself is shown once
    redirect_uris             TEXT[]       NOT NULL,          -- exact return addresses allowed
    post_logout_redirect_uris TEXT[]       NOT NULL DEFAULT '{}',
    is_active                 BOOLEAN      NOT NULL DEFAULT TRUE,
    created_at                TIMESTAMPTZ  NOT NULL DEFAULT now(),
    updated_at                TIMESTAMPTZ  NOT NULL DEFAULT now()
);

-- Person <-> the person's account in one app (e.g. 'user:42' in fanam-pay).
CREATE TABLE IF NOT EXISTS pk_login_links (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    person_id   UUID         NOT NULL REFERENCES pk_users(id) ON DELETE CASCADE,
    client_id   UUID         NOT NULL REFERENCES pk_login_clients(id) ON DELETE CASCADE,
    app_user_id VARCHAR(255) NOT NULL,
    created_at  TIMESTAMPTZ  NOT NULL DEFAULT now(),
    CONSTRAINT uq_pk_login_links_client_app_user UNIQUE (client_id, app_user_id),
    CONSTRAINT uq_pk_login_links_client_person   UNIQUE (client_id, person_id)
);

-- One-time "add a passkey" tickets: an app's backend vouches for its signed-in
-- user, and the login page creates the passkey for that account.
CREATE TABLE IF NOT EXISTS pk_login_tickets (
    id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    ticket_hash  VARCHAR(64)  NOT NULL UNIQUE,
    client_id    UUID         NOT NULL REFERENCES pk_login_clients(id) ON DELETE CASCADE,
    app_user_id  VARCHAR(255) NOT NULL,
    username     VARCHAR(255) NOT NULL,
    display_name VARCHAR(255) NOT NULL,
    created_at   TIMESTAMPTZ  NOT NULL DEFAULT now(),
    expires_at   TIMESTAMPTZ  NOT NULL,
    consumed_at  TIMESTAMPTZ
);

-- One-time authorization codes (authorization code flow with PKCE).
CREATE TABLE IF NOT EXISTS pk_login_codes (
    id             UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    code_hash      VARCHAR(64)  NOT NULL UNIQUE,
    client_id      UUID         NOT NULL REFERENCES pk_login_clients(id) ON DELETE CASCADE,
    person_id      UUID         NOT NULL REFERENCES pk_users(id) ON DELETE CASCADE,
    app_user_id    VARCHAR(255) NOT NULL,
    redirect_uri   TEXT         NOT NULL,
    code_challenge VARCHAR(128) NOT NULL,
    nonce          VARCHAR(255),
    auth_time      TIMESTAMPTZ  NOT NULL,
    created_at     TIMESTAMPTZ  NOT NULL DEFAULT now(),
    expires_at     TIMESTAMPTZ  NOT NULL,
    consumed_at    TIMESTAMPTZ
);

-- The login page's own sign-in sessions:
--   purpose 'sso'      remembers a person across apps, used ONLY by apps with
--                      single_sign_on = TRUE (off by default: each app signs in on its own)
--   purpose 'account'  the short sign-in of the "My passkeys" page (/account)
CREATE TABLE IF NOT EXISTS pk_login_sessions (
    id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    session_hash VARCHAR(64) NOT NULL UNIQUE,
    person_id    UUID        NOT NULL REFERENCES pk_users(id) ON DELETE CASCADE,
    auth_time    TIMESTAMPTZ NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at   TIMESTAMPTZ NOT NULL,
    revoked_at   TIMESTAMPTZ
);
ALTER TABLE pk_login_sessions ADD COLUMN IF NOT EXISTS purpose VARCHAR(16) NOT NULL DEFAULT 'sso';

-- Single sign-on is opt-in per app: FALSE means the login page always asks for
-- the passkey for this app, and signing in or out here never affects other apps.
ALTER TABLE pk_login_clients ADD COLUMN IF NOT EXISTS single_sign_on BOOLEAN NOT NULL DEFAULT FALSE;
