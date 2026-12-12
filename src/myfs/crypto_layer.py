"""Tầng mật mã của MyFS (tài liệu thiết kế, mục 5).

Chỉ chứa các hàm thuần túy về mật mã, độc lập hoàn toàn với định dạng file hay volume:
  - sinh byte ngẫu nhiên an toàn mật mã (CSPRNG)
  - KDF (PBKDF2-HMAC-SHA256 / Argon2id): mật khẩu + salt -> khóa mã hóa và giá trị kiểm tra
  - AES-256-GCM: mã hóa và giải mã kèm xác thực toàn vẹn
  - đệm ngẫu nhiên để cùng nội dung vẫn sinh bản mã có độ dài khác nhau
  - hàm băm SHA-256 và xóa đệm bộ nhớ
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import os
import secrets
import unicodedata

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
    """Lưu cấu hình thuật toán dẫn xuất khóa (KDF) gắn với từng volume."""

    kdf_id: int
    param1: int          # PBKDF2: số vòng lặp. Argon2id: time_cost (t)
    param2: int = 0      # Argon2id: memory_cost (KiB)
    param3: int = 0      # Argon2id: parallelism (p)


# Mặc định theo khuyến nghị OWASP:
#   PBKDF2-HMAC-SHA256 >= 600.000 vòng; Argon2id tối thiểu m=19 MiB, t=2, p=1.
DEFAULT_PBKDF2 = KdfParams(KDF_PBKDF2, 600_000)
DEFAULT_ARGON2ID = KdfParams(KDF_ARGON2ID, 3, 64 * 1024, 1)   # t=3, m=64 MiB, p=1


def random_bytes(n: int) -> bytes:
    """Sinh n byte ngẫu nhiên an toàn mật mã từ CSPRNG của hệ điều hành."""
    return os.urandom(n)


def sha256(data: bytes) -> bytes:
    """Tính giá trị băm SHA-256 (32 byte) của khối dữ liệu đầu vào."""
    return hashlib.sha256(data).digest()


def _password_bytes(password: str | bytes) -> bytes:
    """Chuẩn hóa mật khẩu về chuỗi byte UTF-8.

    Áp dụng chuẩn hóa Unicode NFC để mật khẩu tiếng Việt nhập trên các hệ điều hành
    khác nhau (Windows/macOS/Linux) luôn tạo ra cùng một chuỗi byte.
    """
    if isinstance(password, bytes):
        return password
    return unicodedata.normalize("NFC", password).encode("utf-8")


def derive_master(password: str | bytes, salt: bytes, params: KdfParams) -> bytes:
    """Dẫn xuất khóa chủ (master key) 32 byte từ mật khẩu, salt và tham số KDF."""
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
    """Tách khóa chủ thành cặp (khóa_mã_hóa, giá_trị_kiểm_tra) bằng HMAC-SHA256.

    Chỉ giá_trị_kiểm_tra được ghi xuống đĩa để xác thực mật khẩu;
    khóa_mã_hóa và khóa chủ chỉ tồn tại tạm thời trong bộ nhớ.
    """
    master = derive_master(password, salt, params)
    enc_key = hmac.new(master, LABEL_ENC, hashlib.sha256).digest()
    check = hmac.new(master, LABEL_VERIFY, hashlib.sha256).digest()
    return enc_key, check


def check_equal(a: bytes, b: bytes) -> bool:
    """So sánh hai chuỗi byte theo thời gian hằng (constant-time) để chống timing attack."""
    return hmac.compare_digest(a, b)


# ---------------------------------------------------------------------------
# AES-256-GCM
# ---------------------------------------------------------------------------
def encrypt(key: bytes, plaintext: bytes, aad: bytes = b"") -> tuple[bytes, bytes]:
    """Mã hóa AES-256-GCM với nonce 12 byte ngẫu nhiên mới cho mỗi lần gọi.

    Trả về (iv16, blob):
      - iv16: nonce 12 byte + 4 byte 0 (đủ 16 byte theo bố cục cấu trúc nhị phân)
      - blob: bản mã nối liền thẻ xác thực GCM 16 byte ở cuối
    """
    if len(key) != KEY_SIZE:
        raise ValueError("Khóa phải dài 32 byte")
    nonce = random_bytes(GCM_NONCE_SIZE)
    blob = AESGCM(key).encrypt(nonce, plaintext, aad or None)
    return nonce + bytes(IV_SIZE - GCM_NONCE_SIZE), blob


def decrypt(key: bytes, iv16: bytes, blob: bytes, aad: bytes = b"") -> bytes:
    """Giải mã và xác thực thẻ AES-256-GCM; ném IntegrityError nếu sai khóa hoặc bị sửa."""
    if len(key) != KEY_SIZE:
        raise ValueError("Khóa phải dài 32 byte")
    try:
        return AESGCM(key).decrypt(iv16[:GCM_NONCE_SIZE], blob, aad or None)
    except InvalidTag as exc:
        raise IntegrityError(
            "Thẻ xác thực GCM không hợp lệ: sai khóa hoặc dữ liệu bị hỏng/bị sửa"
        ) from exc


# ---------------------------------------------------------------------------
# Đệm ngẫu nhiên: cùng nội dung + cùng mật khẩu vẫn cho bản mã khác độ dài
# ---------------------------------------------------------------------------
def add_random_padding(data: bytes) -> bytes:
    """Nối thêm 0..4095 byte ngẫu nhiên vào cuối plaintext trước khi mã hóa để giấu kích thước thật."""
    pad_len = secrets.randbelow(MAX_PADDING + 1)
    return data + random_bytes(pad_len)


def strip_padding(plain: bytes, original_size: int) -> bytes:
    """Loại bỏ phần đệm ngẫu nhiên sau giải mã, giữ lại đúng original_size byte gốc."""
    if original_size < 0 or original_size > len(plain):
        raise IntegrityError("original_size không hợp lệ so với dữ liệu giải mã")
    return plain[:original_size]


def wipe(buf: bytearray) -> None:
    """Ghi đè 0 lên bytearray nhạy cảm (best-effort; Python không đảm bảo xóa mọi bản sao)."""
    for i in range(len(buf)):
        buf[i] = 0
