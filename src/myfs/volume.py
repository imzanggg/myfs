"""Tạo và mở volume MyFS (tài liệu thiết kế, mục 6.1 và 6.2).

TODO (người phụ trách lõi volume): hiện thực các hàm dưới đây.
Thứ tự ghi an toàn khi mất điện: dữ liệu file -> DRI (bảng công khai và bản sao)
-> file USB ghi CUỐI CÙNG vì là bản chuẩn.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from .crypto_layer import DEFAULT_PBKDF2, KdfParams
from .structs import FullEntry, Header, PublicEntry


@dataclass
class Volume:
    """Trạng thái của một volume đang mở (giữ trong bộ nhớ)."""
    dri_path: str
    usb_path: str
    header: Header
    public_entries: list[PublicEntry]
    full_entries: list[FullEntry]
    volume_key: bytes = field(default=b"", repr=False)   # khóa volume, chỉ ở RAM

    def save_usb(self) -> None:
        """Mã hóa lại vùng nhạy cảm bằng khóa volume với nonce MỚI rồi ghi file USB."""
        raise NotImplementedError


def create_volume(dri_path: str, usb_path: str, volume_password: str,
                  kdf: KdfParams = DEFAULT_PBKDF2) -> None:
    """Tạo volume rỗng: ghi DRI (header, 127 mục trống, bản sao) và file USB.

    Các bước: sinh volume_id/salt/iv -> derive_keys -> tính password_check ->
    ghi DRI -> tính header_hash -> mã hóa và ghi USB. (Chức năng 1 và 2 của đề)
    """
    raise NotImplementedError


def open_volume(dri_path: str, usb_path: str, volume_password: str) -> Volume:
    """Mở volume: kiểm tra magic, mật khẩu, giải mã USB, kiểm tra chéo DRI-USB.

    Sai mật khẩu -> WrongPasswordError. Thẻ GCM hoặc hash sai -> IntegrityError.
    Nếu lệch giữa DRI và USB: bản USB thắng, sửa lại DRI.
    """
    raise NotImplementedError
