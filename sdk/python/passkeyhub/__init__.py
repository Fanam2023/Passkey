"""PasskeyHub backend SDK.

After a passkey sign-in, PasskeyHub gives the browser a short-lived signed
result. The browser sends it to your backend; verify it here and then run
your own login for that user:

    from passkeyhub import PasskeyHubVerifier, PasskeyResultError

    verifier = PasskeyHubVerifier(issuer="https://passkeyhub.example.com", app_key="my-app")

    user = verifier.verify(passkey_result)       # raises PasskeyResultError if invalid
    user.external_user_id                         # e.g. "42" or "student:a@b.com"
    user.attributes                               # the claims your user_id_template used
"""

from passkeyhub.verifier import (
    InMemoryReplayCache,
    PasskeyHubVerifier,
    PasskeyResultError,
    VerifiedPasskeyUser,
)

__all__ = ["InMemoryReplayCache", "PasskeyHubVerifier", "PasskeyResultError", "VerifiedPasskeyUser"]
__version__ = "1.0.0"
