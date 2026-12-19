"""Additive masking: c = value + server mask + audience mask (mod 2^64)."""
from crypto.ascon import cxof128

M = 2**64

MAX_ENTRIES = 300  # per boat and period


def X(label, key, data, length):
    """Keyed Ascon-CXOF128. The label separates the uses."""
    return cxof128(key + data, label.encode(), length)


def _numbers(data):
    return tuple(int.from_bytes(data[i:i + 8], "little") for i in range(0, len(data), 8))


def message_id(identity_key, period, counter):
    data = period.to_bytes(2, "little") + counter.to_bytes(4, "little")
    return X("id", identity_key, data, 16)


def server_masks(server_key, mid):
    """s1, s2, s3"""
    return _numbers(X("srv", server_key, mid, 24))


def kkp_mask(kkp_key, mid):
    """r1"""
    return _numbers(X("kkp", kkp_key, mid, 8))[0]


def scientist_masks(scientist_key, mid):
    """r2, r3"""
    return _numbers(X("sci", scientist_key, mid, 16))


def hide(value, server_mask, audience_mask):
    return (value + server_mask + audience_mask) % M


def remove(total, masks):
    return (total - sum(masks)) % M
