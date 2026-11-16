# tests/soft_authenticator.py
#
# Minimal software WebAuthn authenticator + client for tests. Produces the same
# JSON a browser's startRegistration()/startAuthentication() sends, with the
# user-verified flag set (as after a fingerprint/PIN prompt). ES256, "none"
# attestation, one discoverable credential per instance.

import hashlib
import json
import os
import struct
from base64 import urlsafe_b64decode, urlsafe_b64encode

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from fido2 import cbor
from fido2.cose import ES256

FLAG_UP = 0x01
FLAG_UV = 0x04
FLAG_AT = 0x40


def b64url(data: bytes) -> str:
    return urlsafe_b64encode(data).decode("ascii").rstrip("=")


def unb64url(data: str) -> bytes:
    return urlsafe_b64decode(data + "=" * (-len(data) % 4))


class SoftAuthenticator:
    def __init__(self, user_verification: bool = True):
        self.flags_uv = FLAG_UV if user_verification else 0
        self.credential_id = None
        self.private_key = None
        self.rp_id = None
        self.user_handle = None
        self.sign_count = 0

    def create(self, options: dict, origin: str) -> dict:
        """navigator.credentials.create() -- `options` is the JSON options object."""
        self.rp_id = options["rp"]["id"]
        self.user_handle = unb64url(options["user"]["id"])
        self.credential_id = os.urandom(32)
        self.private_key = ec.generate_private_key(ec.SECP256R1())

        client_data = json.dumps({
            "type": "webauthn.create",
            "challenge": options["challenge"],
            "origin": origin,
            "crossOrigin": False,
        }).encode()

        cose_key = cbor.encode(ES256.from_cryptography_key(self.private_key.public_key()))
        auth_data = (
            hashlib.sha256(self.rp_id.encode()).digest()
            + bytes([FLAG_UP | self.flags_uv | FLAG_AT])
            + struct.pack(">I", self.sign_count)
            + b"\x00" * 16                                   # aaguid
            + struct.pack(">H", len(self.credential_id))
            + self.credential_id
            + cose_key
        )
        attestation_object = cbor.encode({"fmt": "none", "attStmt": {}, "authData": auth_data})

        return {
            "id": b64url(self.credential_id),
            "rawId": b64url(self.credential_id),
            "type": "public-key",
            "response": {
                "clientDataJSON": b64url(client_data),
                "attestationObject": b64url(attestation_object),
                "transports": ["internal", "hybrid"],
            },
            "clientExtensionResults": {},
            "authenticatorAttachment": "platform",
        }

    def get(self, options: dict, origin: str, bump_counter: bool = True) -> dict:
        """navigator.credentials.get() -- `options` is the JSON options object."""
        if bump_counter:
            self.sign_count += 1
        client_data = json.dumps({
            "type": "webauthn.get",
            "challenge": options["challenge"],
            "origin": origin,
            "crossOrigin": False,
        }).encode()
        auth_data = (
            hashlib.sha256(options["rpId"].encode()).digest()
            + bytes([FLAG_UP | self.flags_uv])
            + struct.pack(">I", self.sign_count)
        )
        signature = self.private_key.sign(
            auth_data + hashlib.sha256(client_data).digest(), ec.ECDSA(hashes.SHA256())
        )
        return {
            "id": b64url(self.credential_id),
            "rawId": b64url(self.credential_id),
            "type": "public-key",
            "response": {
                "clientDataJSON": b64url(client_data),
                "authenticatorData": b64url(auth_data),
                "signature": b64url(signature),
                "userHandle": b64url(self.user_handle),
            },
            "clientExtensionResults": {},
            "authenticatorAttachment": "platform",
        }
