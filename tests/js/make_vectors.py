"""Writes cross-check vectors for tests/js/check_vault.js, made with libsodium through PyNaCl.

Every key in them is generated here, at test time; nothing is committed. The KDF step is computed
with plain keyed BLAKE2b (salt = subkey id, person = context) rather than crypto_kdf, so the
JavaScript side is checked against a second construction of the same function.

    python -I tests/js/make_vectors.py OUT.json
"""

import hashlib
import json
import secrets
import sys
from pathlib import Path

from nacl.bindings import (
    crypto_aead_xchacha20poly1305_ietf_encrypt,
    crypto_box_keypair,
    crypto_box_seal,
)
from nacl.encoding import RawEncoder
from nacl.hash import blake2b
from nacl.pwhash import argon2id

OPSLIMIT = 3
MEMLIMIT = 256 * 1024 * 1024


def kdf(master: bytes, subkey_id: int, context: bytes) -> bytes:
    return blake2b(
        b"",
        digest_size=32,
        key=master,
        salt=subkey_id.to_bytes(8, "little") + bytes(8),
        person=context + bytes(8),
        encoder=RawEncoder,
    )


B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def base58check(payload: bytes) -> str:
    """A second, independent Base58Check for the WIF vectors (integer arithmetic, hashlib)."""
    full = payload + hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    number = int.from_bytes(full, "big")
    text = ""
    while number:
        number, digit = divmod(number, 58)
        text = B58[digit] + text
    return "1" * (len(full) - len(full.lstrip(b"\0"))) + text


def main(out: Path) -> None:
    password = "correct horse battery staple ☕"
    login = "alice"
    salt = secrets.token_bytes(16)
    master = argon2id.kdf(32, password.encode(), salt, opslimit=OPSLIMIT, memlimit=MEMLIMIT)
    auth_key = kdf(master, 1, b"vnauth01")
    wrap_key = kdf(master, 2, b"vnwrap01")
    public_key, secret_key = crypto_box_keypair()
    nonce = secrets.token_bytes(24)
    aad = b"vanity/account-key/v1" + login.encode() + b"\0" + public_key
    wrapped = (
        b"\x01"
        + nonce
        + crypto_aead_xchacha20poly1305_ietf_encrypt(secret_key, aad, nonce, wrap_key)
    )
    finding_key = secrets.token_bytes(32)  # a random secp256k1-sized scalar, test only
    address = "1TestOnlyAddressNotARealOne"
    sealed = crypto_box_seal(b"\x01\x01" + finding_key + address.encode(), public_key)
    vectors = {
        "login": login,
        "password": password,
        "salt": salt.hex(),
        "opslimit": OPSLIMIT,
        "memlimit": MEMLIMIT,
        "auth_key": auth_key.hex(),
        "wrap_key": wrap_key.hex(),
        "public_key": public_key.hex(),
        "secret_key": secret_key.hex(),
        "wrapped": wrapped.hex(),
        "finding_key": finding_key.hex(),
        "address": address,
        "sealed": sealed.hex(),
        # WIF of random keys, including ones with leading zero bytes.
        "wif": [
            {"key": key.hex(), "wif": base58check(b"\x80" + key + b"\x01")}
            for key in (
                secrets.token_bytes(32),
                secrets.token_bytes(32),
                bytes(1) + secrets.token_bytes(31),
                bytes(2) + secrets.token_bytes(30),
            )
        ],
        "zeros": base58check(bytes(3) + b"\x01"),
    }
    out.write_text(json.dumps(vectors), encoding="utf-8")


if __name__ == "__main__":
    main(Path(sys.argv[1]))
