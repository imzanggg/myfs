import pytest

from myfs import constants as C
from myfs.crypto_layer import (
    KdfParams, add_random_padding, check_equal, decrypt, derive_keys,
    encrypt, random_bytes, sha256, strip_padding,
)
from myfs.errors import IntegrityError

# Số vòng nhỏ để test chạy nhanh. Giá trị thật dùng DEFAULT_PBKDF2.
FAST = KdfParams(C.KDF_PBKDF2, 1000)


def test_derive_keys_deterministic_and_salt_dependent():
    salt = random_bytes(16)
    k1, c1 = derive_keys("mật khẩu", salt, FAST)
    k2, c2 = derive_keys("mật khẩu", salt, FAST)
    assert (k1, c1) == (k2, c2)
    k3, c3 = derive_keys("mật khẩu", random_bytes(16), FAST)
    assert k1 != k3 and c1 != c3
    assert k1 != c1 and len(k1) == len(c1) == 32


def test_wrong_password_changes_check():
    salt = random_bytes(16)
    _, good = derive_keys("đúng", salt, FAST)
    _, bad = derive_keys("sai", salt, FAST)
    assert check_equal(good, good)
    assert not check_equal(good, bad)


def test_password_normalization_nfc():
    salt = random_bytes(16)
    composed = "\u00e9"          # é dạng dựng sẵn
    decomposed = "e\u0301"       # e + dấu sắc
    assert derive_keys(composed, salt, FAST) == derive_keys(decomposed, salt, FAST)


def test_encrypt_decrypt_roundtrip():
    key = random_bytes(32)
    iv, blob = encrypt(key, b"noi dung bi mat")
    assert len(iv) == 16 and iv[12:] == bytes(4)
    assert decrypt(key, iv, blob) == b"noi dung bi mat"


def test_same_input_gives_different_ciphertext():
    key = random_bytes(32)
    iv1, b1 = encrypt(key, b"abc")
    iv2, b2 = encrypt(key, b"abc")
    assert iv1 != iv2 and b1 != b2


def test_tamper_and_wrong_key_detected():
    key = random_bytes(32)
    iv, blob = encrypt(key, b"du lieu")
    tampered = bytearray(blob)
    tampered[0] ^= 1
    with pytest.raises(IntegrityError):
        decrypt(key, iv, bytes(tampered))
    with pytest.raises(IntegrityError):
        decrypt(random_bytes(32), iv, blob)


def test_padding_varies_and_strips():
    data = b"x" * 100
    lengths = {len(add_random_padding(data)) for _ in range(30)}
    assert len(lengths) > 1                       # độ dài thay đổi
    padded = add_random_padding(data)
    assert strip_padding(padded, 100) == data
    with pytest.raises(IntegrityError):
        strip_padding(b"abc", 10)


def test_sha256_known_value():
    assert sha256(b"").hex() == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


def test_argon2id_if_available():
    pytest.importorskip("argon2")
    params = KdfParams(C.KDF_ARGON2ID, 1, 1024, 1)   # nhỏ để test nhanh
    salt = random_bytes(16)
    assert derive_keys("pw", salt, params) == derive_keys("pw", salt, params)
