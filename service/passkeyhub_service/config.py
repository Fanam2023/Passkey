# Service-wide settings. Per-application settings (domain, origins, how to
# recognise the app's users) live in the pk_applications table instead.

import os

from dotenv import load_dotenv

load_dotenv()

DATABASE_URL = os.getenv("PASSKEYHUB_DATABASE_URL")
if not DATABASE_URL:
    raise RuntimeError("PASSKEYHUB_DATABASE_URL is not set -- copy .env.example to .env and fill it in")

# development | production. Production refuses to auto-create a signing key.
ENVIRONMENT = os.getenv("PASSKEYHUB_ENV", "development").strip().lower()

# Public base URL of this service. Written as `iss` into every signed result,
# and the backend SDK fetches the public keys from <ISSUER>/.well-known/jwks.json.
ISSUER = os.getenv("PASSKEYHUB_ISSUER", "http://localhost:8100").rstrip("/")

# EC P-256 private key (PEM) that signs sign-in results.
SIGNING_KEY_FILE = os.getenv("PASSKEYHUB_SIGNING_KEY_FILE", ".keys/signing-key.pem")

# How long a challenge stays usable, and how long a signed sign-in result is
# valid for the app's backend to exchange.
CHALLENGE_TTL_SECONDS = int(os.getenv("PASSKEYHUB_CHALLENGE_TTL_SECONDS", "300"))
CEREMONY_TIMEOUT_MS = CHALLENGE_TTL_SECONDS * 1000
RESULT_TTL_SECONDS = int(os.getenv("PASSKEYHUB_RESULT_TTL_SECONDS", "60"))

# Timeout for calling an application's token-introspection URL.
INTROSPECTION_TIMEOUT_SECONDS = float(os.getenv("PASSKEYHUB_INTROSPECTION_TIMEOUT_SECONDS", "5"))

# ── Common login page (OpenID Connect provider, see login.py) ───────────────
# The pk_applications row whose passkeys the common login page uses. Its rp_id
# is the login page's own domain, so one passkey serves every connected app.
LOGIN_APP_KEY = os.getenv("PASSKEYHUB_LOGIN_APP_KEY", "fanam-login")
# How long the login page remembers a signed-in person (single sign-on).
LOGIN_SESSION_SECONDS = int(os.getenv("PASSKEYHUB_LOGIN_SESSION_SECONDS", str(8 * 3600)))
LOGIN_COOKIE_NAME = os.getenv("PASSKEYHUB_LOGIN_COOKIE_NAME", "pkh_login_session")
# One-time codes the login page hands back to an app, add-a-passkey tickets an
# app's backend asks for, and the signed request the login page carries.
LOGIN_CODE_TTL_SECONDS = int(os.getenv("PASSKEYHUB_LOGIN_CODE_TTL_SECONDS", "60"))
LOGIN_TICKET_TTL_SECONDS = int(os.getenv("PASSKEYHUB_LOGIN_TICKET_TTL_SECONDS", "300"))
LOGIN_REQUEST_TTL_SECONDS = int(os.getenv("PASSKEYHUB_LOGIN_REQUEST_TTL_SECONDS", "600"))
ID_TOKEN_TTL_SECONDS = int(os.getenv("PASSKEYHUB_ID_TOKEN_TTL_SECONDS", "300"))
# Name shown on the login page.
LOGIN_BRAND_NAME = os.getenv("PASSKEYHUB_LOGIN_BRAND_NAME", "Fanam")
# "My passkeys" page (/account): a short sign-in of its own, separate from any app.
ACCOUNT_COOKIE_NAME = os.getenv("PASSKEYHUB_ACCOUNT_COOKIE_NAME", "pkh_account_session")
ACCOUNT_SESSION_SECONDS = int(os.getenv("PASSKEYHUB_ACCOUNT_SESSION_SECONDS", "900"))
