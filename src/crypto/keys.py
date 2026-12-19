import secrets

from crypto.ascon import aead_decrypt, aead_encrypt
from crypto.masking import X

KEY_BYTES = 16


def new_key():
    return secrets.token_bytes(KEY_BYTES)


def seal_key(server_key):
    return X("seal", server_key, b"", KEY_BYTES)


def lock_server_key(delivery_key, number, period, server_key):
    # one key per period, so nonces never repeat
    nonce = period.to_bytes(16, "little")
    return aead_encrypt(delivery_key, nonce, number.to_bytes(4, "little"), server_key)


def unlock_server_key(delivery_key, number, period, locked):
    nonce = period.to_bytes(16, "little")
    return aead_decrypt(delivery_key, nonce, number.to_bytes(4, "little"), locked)
