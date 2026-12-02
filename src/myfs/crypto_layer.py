"""Tầng mật mã của MyFS (tài liệu thiết kế, mục 5).

Chỉ chứa các hàm thuần túy về mật mã, không biết gì về file hay volume:
  - sinh số ngẫu nhiên
  - KDF: mật khẩu + salt -> khóa mã hóa và giá trị kiểm tra
  - AES-256-GCM: mã hóa và giải mã kèm xác thực
  - đệm ngẫu nhiên để bản mã mỗi lần một độ dài khác nhau
  - SHA-256
"""
from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import unicodedata
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .constants import (
    GCM_NONCE_SIZE,
    IV_SIZE,
    KDF_ARGON2ID,
    KDF_PBKDF2,
    KEY_SIZE,
    LABEL_ENC,
    LABEL_VERIFY,
    MAX_PADDING,
)
from .errors import FormatError, IntegrityError


# ---------------------------------------------------------------------------
# Tham số KDF (được lưu trong header để sau này tăng độ khó vẫn mở được volume cũ)
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class KdfParams:
    kdf_id: int
    param1: int          # PBKDF2: số vòng lặp. Argon2id: t (số lượt)
    param2: int = 0      # Argon2id: bộ nhớ (KiB)
    param3: int = 0      # Argon2id: độ song song p


# Mặc định theo khuyến nghị OWASP (nên đối chiếu lại trước khi nộp báo cáo):
#   PBKDF2-HMAC-SHA256 >= 600.000 vòng; Argon2id tối thiểu m=19 MiB, t=2, p=1.
DEFAULT_PBKDF2 = KdfParams(KDF_PBKDF2, 600_000)
DEFAULT_ARGON2ID = KdfParams(KDF_ARGON2ID, 3, 64 * 1024, 1)   # t=3, m=64 MiB, p=1


def random_bytes(n: int) -> bytes:
    """Số ngẫu nhiên an toàn mật mã (CSPRNG của hệ điều hành). Không dùng random."""
    return os.urandom(n)


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def _password_bytes(password: str | bytes) -> bytes:
    """Chuẩn hóa mật khẩu về bytes.

    Chuỗi được chuẩn hóa Unicode NFC để mật khẩu có dấu tiếng Việt gõ trên
    Windows và Linux cho ra cùng một chuỗi byte.
    """
    if isinstance(password, bytes):
        return password
    return unicodedata.normalize("NFC", password).encode("utf-8")


def derive_master(password: str | bytes, salt: bytes, params: KdfParams) -> bytes:
    """Mật khẩu + salt -> khóa chủ (master) 32 byte, bằng KDF được chọn."""
    pw = _password_bytes(password)
    if params.kdf_id == KDF_PBKDF2:
        return hashlib.pbkdf2_hmac("sha256", pw, salt, params.param1, dklen=KEY_SIZE)
    if params.kdf_id == KDF_ARGON2ID:
        try:
            from argon2.low_level import Type, hash_secret_raw
        except ImportError as exc:  # pragma: no cover
            raise FormatError("Cần cài argon2-cffi để dùng Argon2id") from exc
        return hash_secret_raw(
            secret=pw,
            salt=salt,
            time_cost=params.param1,
            memory_cost=params.param2,
            parallelism=params.param3,
            hash_len=KEY_SIZE,
            type=Type.ID,
        )
    raise FormatError(f"KDF không hỗ trợ: {params.kdf_id}")


def derive_keys(password: str | bytes, salt: bytes, params: KdfParams) -> tuple[bytes, bytes]:
    """Trả về (khóa_mã, giá_trị_kiểm_tra).

    Chỉ giá_trị_kiểm_tra được lưu. Khóa mã và master chỉ nằm trong bộ nhớ.
    """
    master = derive_master(password, salt, params)
    enc_key = hmac.new(master, LABEL_ENC, hashlib.sha256).digest()
    check = hmac.new(master, LABEL_VERIFY, hashlib.sha256).digest()
    return enc_key, check


def check_equal(a: bytes, b: bytes) -> bool:
    """So sánh hai giá trị theo thời gian không đổi (tránh lộ qua thời gian)."""
    return hmac.compare_digest(a, b)


# ---------------------------------------------------------------------------
# AES-256-GCM
# ---------------------------------------------------------------------------
def encrypt(key: bytes, plaintext: bytes, aad: bytes = b"") -> tuple[bytes, bytes]:
    """Mã hóa bằng AES-256-GCM với nonce ngẫu nhiên mới.

    Trả về (iv16, blob). iv16 gồm nonce 12 byte + 4 byte 0 (khớp trường IV 16
    byte trong thiết kế). blob = bản mã + thẻ xác thực 16 byte.
    Không bao giờ dùng lại nonce với cùng một khóa: hàm này luôn sinh nonce mới.
    """
    if len(key) != KEY_SIZE:
        raise ValueError("Khóa phải dài 32 byte")
    nonce = random_bytes(GCM_NONCE_SIZE)
    blob = AESGCM(key).encrypt(nonce, plaintext, aad or None)
    return nonce + bytes(IV_SIZE - GCM_NONCE_SIZE), blob


def decrypt(key: bytes, iv16: bytes, blob: bytes, aad: bytes = b"") -> bytes:
    """Giải mã AES-256-GCM. Thẻ sai (sai khóa hoặc dữ liệu bị sửa) -> IntegrityError."""
    if len(key) != KEY_SIZE:
        raise ValueError("Khóa phải dài 32 byte")
    try:
        return AESGCM(key).decrypt(iv16[:GCM_NONCE_SIZE], blob, aad or None)
    except InvalidTag as exc:
        raise IntegrityError("Thẻ xác thực GCM không hợp lệ: sai khóa hoặc dữ liệu bị hỏng/bị sửa") from exc


# ---------------------------------------------------------------------------
# Đệm ngẫu nhiên: cùng nội dung + cùng mật khẩu vẫn ra bản mã khác độ dài
# ---------------------------------------------------------------------------
def add_random_padding(data: bytes) -> bytes:
    """Nối 0..4095 byte ngẫu nhiên vào cuối dữ liệu trước khi mã hóa."""
    pad_len = secrets.randbelow(MAX_PADDING + 1)
    return data + random_bytes(pad_len)


def strip_padding(plain: bytes, original_size: int) -> bytes:
    """Cắt phần đệm, giữ lại đúng original_size byte đầu."""
    if original_size < 0 or original_size > len(plain):
        raise IntegrityError("original_size không hợp lệ so với dữ liệu giải mã")
    return plain[:original_size]


def wipe(buf: bytearray) -> None:
    """Ghi đè 0 lên bộ đệm (cố gắng hết sức; Python không đảm bảo xóa mọi bản sao)."""
    for i in range(len(buf)):
        buf[i] = 0
