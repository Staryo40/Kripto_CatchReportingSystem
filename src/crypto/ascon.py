"""Ascon-AEAD128 and Ascon-CXOF128 (NIST SP 800-232). Not hardened against timing attacks."""
import hmac

MASK64 = 2**64 - 1
ROUND_CONSTANTS = [0xF0, 0xE1, 0xD2, 0xC3, 0xB4, 0xA5, 0x96, 0x87, 0x78, 0x69, 0x5A, 0x4B]

IV_AEAD128 = 0x00001000808C0001
IV_CXOF128 = 0x0000080000CC0004

rounds_done = 0  # read by experiment.py


class SealError(ValueError):
    pass


def permute(state, rounds):
    global rounds_done
    rounds_done += rounds
    x0, x1, x2, x3, x4 = state
    for constant in ROUND_CONSTANTS[12 - rounds:]:
        x2 ^= constant
        # 5-bit S-box on all 64 columns at once
        x0 ^= x4
        x4 ^= x3
        x2 ^= x1
        t0 = x0 ^ (~x1 & x2)
        t1 = x1 ^ (~x2 & x3)
        t2 = x2 ^ (~x3 & x4)
        t3 = x3 ^ (~x4 & x0)
        t4 = x4 ^ (~x0 & x1)
        t1 ^= t0
        t0 ^= t4
        t3 ^= t2
        t2 ^= MASK64
        # linear diffusion
        x0 = t0 ^ (t0 >> 19 | t0 << 45 & MASK64) ^ (t0 >> 28 | t0 << 36 & MASK64)
        x1 = t1 ^ (t1 >> 61 | t1 << 3 & MASK64) ^ (t1 >> 39 | t1 << 25 & MASK64)
        x2 = t2 ^ (t2 >> 1 | t2 << 63 & MASK64) ^ (t2 >> 6 | t2 << 58 & MASK64)
        x3 = t3 ^ (t3 >> 10 | t3 << 54 & MASK64) ^ (t3 >> 17 | t3 << 47 & MASK64)
        x4 = t4 ^ (t4 >> 7 | t4 << 57 & MASK64) ^ (t4 >> 41 | t4 << 23 & MASK64)
    state[:] = [x0, x1, x2, x3, x4]


def _word(data):
    return int.from_bytes(data, "little")


def _bytes(word):
    return word.to_bytes(8, "little")


def _pad(data, rate):
    return data + b"\x01" + bytes(rate - 1 - len(data) % rate)


def cxof128(message, customization, length):
    if len(customization) > 256:
        raise ValueError("customization string is longer than 256 bytes")
    state = [IV_CXOF128, 0, 0, 0, 0]
    permute(state, 12)
    absorbed = _bytes(8 * len(customization)) + _pad(customization, 8) + _pad(message, 8)
    for i in range(0, len(absorbed), 8):
        state[0] ^= _word(absorbed[i:i + 8])
        permute(state, 12)
    output = _bytes(state[0])
    while len(output) < length:
        permute(state, 12)
        output += _bytes(state[0])
    return output[:length]


def _aead_start(key, nonce, associated_data):
    if len(key) != 16 or len(nonce) != 16:
        raise ValueError("key and nonce must be 16 bytes")
    k0, k1 = _word(key[:8]), _word(key[8:])
    state = [IV_AEAD128, k0, k1, _word(nonce[:8]), _word(nonce[8:])]
    permute(state, 12)
    state[3] ^= k0
    state[4] ^= k1
    if associated_data:
        padded = _pad(associated_data, 16)
        for i in range(0, len(padded), 16):
            state[0] ^= _word(padded[i:i + 8])
            state[1] ^= _word(padded[i + 8:i + 16])
            permute(state, 8)
    state[4] ^= 1 << 63
    return state, k0, k1


def _aead_tag(state, k0, k1):
    state[2] ^= k0
    state[3] ^= k1
    permute(state, 12)
    return _bytes(state[3] ^ k0) + _bytes(state[4] ^ k1)


def aead_encrypt(key, nonce, associated_data, plaintext):
    state, k0, k1 = _aead_start(key, nonce, associated_data)
    padded = _pad(plaintext, 16)
    ciphertext = b""
    for i in range(0, len(padded), 16):
        if i:
            permute(state, 8)
        state[0] ^= _word(padded[i:i + 8])
        state[1] ^= _word(padded[i + 8:i + 16])
        ciphertext += _bytes(state[0]) + _bytes(state[1])
    return ciphertext[:len(plaintext)] + _aead_tag(state, k0, k1)


def aead_decrypt(key, nonce, associated_data, sealed):
    if len(sealed) < 16:
        raise SealError("sealed data is too short")
    ciphertext, tag = sealed[:-16], sealed[-16:]
    state, k0, k1 = _aead_start(key, nonce, associated_data)
    plaintext = b""
    for i in range(0, len(ciphertext) + 1, 16):
        if i:
            permute(state, 8)
        block = ciphertext[i:i + 16]
        stream = _bytes(state[0]) + _bytes(state[1])
        part = bytes(a ^ b for a, b in zip(block, stream))
        plaintext += part
        if len(block) == 16:
            state[0], state[1] = _word(block[:8]), _word(block[8:])
        else:
            last = _pad(part, 16)
            state[0] ^= _word(last[:8])
            state[1] ^= _word(last[8:])
    if not hmac.compare_digest(_aead_tag(state, k0, k1), tag):
        raise SealError("the seal does not match")
    return plaintext
