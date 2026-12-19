from pathlib import Path

import pytest

from crypto.ascon import SealError, aead_decrypt, aead_encrypt, cxof128

VECTORS = Path(__file__).parent / "vectors"


def read_vectors(name):
    cases = []
    for block in (VECTORS / name).read_text().strip().split("\n\n"):
        fields = dict(line.split(" =", 1) for line in block.splitlines())
        cases.append({k: bytes.fromhex(v) for k, v in fields.items() if k != "Count"})
    assert len(cases) == 1089
    return cases


def test_cxof128_official_vectors():
    for c in read_vectors("LWC_CXOF_KAT_128_512.txt"):
        assert cxof128(c["Msg"], c["Z"], len(c["MD"])) == c["MD"]


def test_aead128_official_vectors():
    for c in read_vectors("LWC_AEAD_KAT_128_128.txt"):
        assert aead_encrypt(c["Key"], c["Nonce"], c["AD"], c["PT"]) == c["CT"]
        assert aead_decrypt(c["Key"], c["Nonce"], c["AD"], c["CT"]) == c["PT"]


def test_aead128_detects_every_changed_byte():
    key, nonce = bytes(16), bytes(range(16))
    sealed = aead_encrypt(key, nonce, b"header", b"twenty-four bytes inside")
    for i in range(len(sealed)):
        changed = bytearray(sealed)
        changed[i] ^= 1
        with pytest.raises(SealError):
            aead_decrypt(key, nonce, b"header", bytes(changed))
    with pytest.raises(SealError):
        aead_decrypt(key, nonce, b"Header", sealed)
