import time
import uuid

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from passkeyhub import PasskeyHubVerifier, PasskeyResultError

ISSUER = "https://passkeyhub.test"
APP = "my-app"


class StaticKeys:
    """Stands in for PyJWKClient: returns one fixed public key."""

    def __init__(self, public_key):
        self.public_key = public_key

    def get_signing_key_from_jwt(self, _token):
        return type("Key", (), {"key": self.public_key})()


@pytest.fixture
def signer():
    key = ec.generate_private_key(ec.SECP256R1())

    def sign(claims=None, headers=None, private_key=key, **overrides):
        now = int(time.time())
        body = {"iss": ISSUER, "aud": APP, "sub": "student:a@b.com", "jti": str(uuid.uuid4()),
                "iat": now, "exp": now + 60, "attrs": {"account_type": "student", "identifier": "a@b.com"},
                "cid": "cred-1", "amr": ["passkey"]}
        body.update(claims or {})
        body.update(overrides)
        return jwt.encode(body, private_key, algorithm="ES256",
                          headers={"typ": "passkeyhub-result+jwt", **(headers or {})})

    sign.public_key = key.public_key()
    return sign


@pytest.fixture
def verifier(signer):
    return PasskeyHubVerifier(issuer=ISSUER, app_key=APP, jwks_client=StaticKeys(signer.public_key))


def test_valid_result(verifier, signer):
    user = verifier.verify(signer())
    assert user.external_user_id == "student:a@b.com"
    assert user.attributes == {"account_type": "student", "identifier": "a@b.com"}
    assert user.credential_id == "cred-1"


def code_of(verifier, token):
    with pytest.raises(PasskeyResultError) as e:
        verifier.verify(token)
    return e.value.code


def test_missing_or_malformed(verifier):
    assert code_of(verifier, None) == "missing_result"
    assert code_of(verifier, "not-a-jwt") == "invalid_result"


def test_reused_result_is_rejected(verifier, signer):
    token = signer()
    verifier.verify(token)
    assert code_of(verifier, token) == "result_already_used"


def test_expired(verifier, signer):
    now = int(time.time())
    assert code_of(verifier, signer(iat=now - 120, exp=now - 60)) == "expired_result"


def test_other_application(verifier, signer):
    assert code_of(verifier, signer(aud="other-app")) == "wrong_application"


def test_wrong_issuer(verifier, signer):
    assert code_of(verifier, signer(iss="https://evil.test")) == "invalid_result"


def test_forged_signature(verifier, signer):
    other_key = ec.generate_private_key(ec.SECP256R1())
    assert code_of(verifier, signer(private_key=other_key)) == "invalid_result"


def test_not_a_passkeyhub_token(verifier, signer):
    assert code_of(verifier, signer(headers={"typ": "JWT"})) == "invalid_result"
    hs = jwt.encode({"sub": "x", "aud": APP, "iss": ISSUER, "exp": time.time() + 60}, "s" * 32, algorithm="HS256")
    assert code_of(verifier, hs) == "invalid_result"


def test_missing_required_claim(verifier, signer):
    token = jwt.encode({"iss": ISSUER, "aud": APP, "sub": "x", "iat": int(time.time()), "exp": int(time.time()) + 60},
                       ec.generate_private_key(ec.SECP256R1()), algorithm="ES256",
                       headers={"typ": "passkeyhub-result+jwt"})
    v = PasskeyHubVerifier(issuer=ISSUER, app_key=APP, jwks_client=StaticKeys(signer.public_key))
    assert code_of(v, token) == "invalid_result"
