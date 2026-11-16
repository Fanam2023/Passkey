"""PasskeyHub service: passkey (WebAuthn) registration and sign-in shared by
many applications. Each application is a row in pk_applications with its own
domain, allowed origins and a rule for recognising its logged-in users."""

__version__ = "1.0.0"
