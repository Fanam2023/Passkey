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
