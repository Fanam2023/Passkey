"""PasskeyHub backend SDK.

Common Fanam login page (recommended): the login page signs the person in
with their passkey and returns a one-time code; swap it for the account in
your app, then run your own login:

    from passkeyhub import FanamLoginClient, FanamLoginError

    login = FanamLoginClient(issuer="https://login.example.com", client_id="my-app", client_secret=SECRET)
    user = login.exchange_code(code, code_verifier, redirect_uri)   # raises FanamLoginError
    user.app_user_id                                                # e.g. "business:42"

Per-app passkeys (earlier integrations): after a passkey sign-in, PasskeyHub
gives the browser a short-lived signed result; verify it here:

    from passkeyhub import PasskeyHubVerifier, PasskeyResultError

    verifier = PasskeyHubVerifier(issuer="https://passkeyhub.example.com", app_key="my-app")
    user = verifier.verify(passkey_result)       # raises PasskeyResultError if invalid
    user.external_user_id                         # e.g. "42" or "student:a@b.com"
"""

from passkeyhub.login import FanamLoginClient, FanamLoginError, FanamLoginUser
from passkeyhub.verifier import (
    InMemoryReplayCache,
    PasskeyHubVerifier,
    PasskeyResultError,
    VerifiedPasskeyUser,
)

__all__ = [
    "FanamLoginClient", "FanamLoginError", "FanamLoginUser",
    "InMemoryReplayCache", "PasskeyHubVerifier", "PasskeyResultError", "VerifiedPasskeyUser",
]
__version__ = "1.1.0"
