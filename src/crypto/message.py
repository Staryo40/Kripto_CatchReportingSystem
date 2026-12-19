import struct
from typing import NamedTuple

from crypto.ascon import SealError, aead_decrypt, aead_encrypt

HEADER = struct.Struct("<16sHBHH")
NUMBERS = struct.Struct("<3Q")
TAG_BYTES = 16
MESSAGE_BYTES = HEADER.size + NUMBERS.size + TAG_BYTES


class Header(NamedTuple):
    mid: bytes
    company: int
    zone: int
    species: int
    period: int


def seal_message(key, header, numbers):
    packed = HEADER.pack(*header)
    return packed + aead_encrypt(key, header.mid, packed, NUMBERS.pack(*numbers))


def read_header(message):
    if len(message) != MESSAGE_BYTES:
        raise SealError(f"a message has {MESSAGE_BYTES} bytes, not {len(message)}")
    return Header(*HEADER.unpack(message[:HEADER.size]))


def open_message(key, message):
    header = read_header(message)
    numbers = aead_decrypt(key, header.mid, message[:HEADER.size], message[HEADER.size:])
    return header, NUMBERS.unpack(numbers)
