"""Đọc/ghi các cấu trúc nhị phân của MyFS (tài liệu thiết kế, mục 4).

Mọi cấu trúc đều có kích thước cố định và mã hóa theo thứ tự byte little-endian.
Module này chỉ chuyển đổi qua lại giữa đối tượng Python và bytes, hoàn toàn
không thực hiện thao tác I/O tập tin hay xử lý mật mã.
"""
from __future__ import annotations

from dataclasses import dataclass
import struct

from .constants import (
    BACKUP_HEADER_OFFSET,
    BACKUP_TABLE_OFFSET,
    BLOCK_ALIGN,
    DATA_REGION_OFFSET,
    FULL_ENTRY_FMT,
    FULL_ENTRY_SIZE,
    HEADER_FMT,
    HEADER_SIZE,
    KDF_PBKDF2,
    MAGIC_DRI,
    MAX_FILES,
    MAX_NAME_BYTES,
    MAX_PATH_BYTES,
    PUBLIC_ENTRY_FMT,
    PUBLIC_ENTRY_SIZE,
    PUBLIC_TABLE_OFFSET,
    PUBLIC_TABLE_SIZE,
    STATE_EMPTY,
    USB_INNER_HEADER_FMT,
    USB_INNER_HEADER_SIZE,
    USB_PLAIN_SIZE,
    VERSION,
)
from .errors import FormatError, LimitError

# Kiểm tra ngay lúc import để phát hiện lỗi nếu chuỗi định dạng struct bị sửa lệch kích thước.
assert struct.calcsize(HEADER_FMT) == HEADER_SIZE
assert struct.calcsize(PUBLIC_ENTRY_FMT) == PUBLIC_ENTRY_SIZE
assert struct.calcsize(FULL_ENTRY_FMT) == FULL_ENTRY_SIZE
assert struct.calcsize(USB_INNER_HEADER_FMT) == USB_INNER_HEADER_SIZE
assert MAX_FILES * PUBLIC_ENTRY_SIZE <= PUBLIC_TABLE_SIZE

ZERO16 = bytes(16)
ZERO32 = bytes(32)


def align_up(n: int, align: int = BLOCK_ALIGN) -> int:
    """Làm tròn số nguyên n lên bội số gần nhất của align (mặc định 512 byte)."""
    return (n + align - 1) // align * align


def _need_len(name: str, value: bytes, size: int) -> None:
    """Kiểm tra độ dài chính xác của trường bytes nhị phân; ném FormatError nếu sai."""
    if len(value) != size:
        raise FormatError(f"{name} phải dài đúng {size} byte (nhận {len(value)})")


def _decode(raw: bytes) -> str:
    """Loại bỏ byte 0 đệm ở cuối vùng cố định và giải mã chuỗi UTF-8."""
    return raw.rstrip(b"\x00").decode("utf-8")


# ---------------------------------------------------------------------------
# Header của DRI (512 byte)
# ---------------------------------------------------------------------------
@dataclass
class Header:
    """Cấu trúc header 512 byte nằm ở đầu file DRI (và có bản sao dự phòng)."""

    volume_id: bytes
    volume_salt: bytes
    password_check: bytes
    kdf_id: int = KDF_PBKDF2
    kdf_param1: int = 0
    kdf_param2: int = 0
    kdf_param3: int = 0
    version: int = VERSION
    max_files: int = MAX_FILES
    public_table_offset: int = PUBLIC_TABLE_OFFSET
    data_region_offset: int = DATA_REGION_OFFSET
    backup_header_offset: int = BACKUP_HEADER_OFFSET
    backup_table_offset: int = BACKUP_TABLE_OFFSET

    def pack(self) -> bytes:
        """Đóng gói đối tượng Header thành đúng 512 byte nhị phân."""
        _need_len("volume_id", self.volume_id, 16)
        _need_len("volume_salt", self.volume_salt, 16)
        _need_len("password_check", self.password_check, 32)
        return struct.pack(
            HEADER_FMT,
            MAGIC_DRI,
            self.version,
            self.max_files,
            self.volume_id,
            self.public_table_offset,
            self.data_region_offset,
            self.kdf_id,
            self.kdf_param1,
            self.kdf_param2,
            self.kdf_param3,
            self.volume_salt,
            self.password_check,
            self.backup_header_offset,
            self.backup_table_offset,
        )

    @classmethod
    def unpack(cls, raw: bytes) -> "Header":
        """Giải mã 512 byte thô thành Header, kiểm tra magic và phiên bản định dạng."""
        if len(raw) != HEADER_SIZE:
            raise FormatError(f"Header phải dài {HEADER_SIZE} byte (nhận {len(raw)})")
        (
            magic,
            version,
            max_files,
            volume_id,
            table_off,
            data_off,
            kdf_id,
            p1,
            p2,
            p3,
            salt,
            check,
            backup_header,
            backup_table,
        ) = struct.unpack(HEADER_FMT, raw)
        if magic != MAGIC_DRI:
            raise FormatError("Sai magic: đây không phải file MyFS.DRI")
        if version != VERSION:
            raise FormatError(f"Phiên bản định dạng không hỗ trợ: {version}")
        return cls(
            volume_id=volume_id,
            volume_salt=salt,
            password_check=check,
            kdf_id=kdf_id,
            kdf_param1=p1,
            kdf_param2=p2,
            kdf_param3=p3,
            version=version,
            max_files=max_files,
            public_table_offset=table_off,
            data_region_offset=data_off,
            backup_header_offset=backup_header,
            backup_table_offset=backup_table,
        )


# ---------------------------------------------------------------------------
# Mục công khai trong DRI (32 byte)
# ---------------------------------------------------------------------------
@dataclass
class PublicEntry:
    """Thông tin công khai tối thiểu của 1 mục trong DRI (không lộ tên/thuộc tính)."""

    state: int = STATE_EMPTY
    data_offset: int = 0     # Tính từ DATA_REGION_OFFSET, căn bội số 512 byte
    stored_size: int = 0     # Kích thước thực của khối dữ liệu (đã gồm tag GCM nếu mã hóa)

    def pack(self) -> bytes:
        """Đóng gói 1 mục công khai thành đúng 32 byte."""
        return struct.pack(PUBLIC_ENTRY_FMT, self.state, self.data_offset, self.stored_size)

    @classmethod
    def unpack(cls, raw: bytes) -> "PublicEntry":
        """Giải mã 32 byte thành đối tượng PublicEntry."""
        if len(raw) != PUBLIC_ENTRY_SIZE:
            raise FormatError(f"Mục công khai phải dài {PUBLIC_ENTRY_SIZE} byte")
        state, data_offset, stored_size = struct.unpack(PUBLIC_ENTRY_FMT, raw)
        return cls(state, data_offset, stored_size)


def pack_public_table(entries: list[PublicEntry]) -> bytes:
    """Đóng gói đủ 127 mục công khai thành vùng 4096 byte (đệm 0 ở phần dư cuối bảng)."""
    if len(entries) != MAX_FILES:
        raise FormatError(f"Cần đúng {MAX_FILES} mục (nhận {len(entries)})")
    body = b"".join(e.pack() for e in entries)
    return body + bytes(PUBLIC_TABLE_SIZE - len(body))


def unpack_public_table(raw: bytes) -> list[PublicEntry]:
    """Giải mã vùng 4096 byte thành danh sách 127 đối tượng PublicEntry."""
    if len(raw) != PUBLIC_TABLE_SIZE:
        raise FormatError(f"Bảng công khai phải dài {PUBLIC_TABLE_SIZE} byte")
    return [
        PublicEntry.unpack(raw[i * PUBLIC_ENTRY_SIZE : (i + 1) * PUBLIC_ENTRY_SIZE])
        for i in range(MAX_FILES)
    ]


# ---------------------------------------------------------------------------
# Mục đầy đủ trong USB (1024 byte)
# ---------------------------------------------------------------------------
@dataclass
class FullEntry:
    """Metadata đầy đủ và nhạy cảm của 1 tập tin, được mã hóa bên trong file USB."""

    state: int = STATE_EMPTY
    protection_mode: int = 0
    attributes: int = 0
    data_offset: int = 0
    stored_size: int = 0
    original_size: int = 0
    created_time: int = 0     # Mốc thời gian nanosecond từ Unix epoch
    modified_time: int = 0
    accessed_time: int = 0
    file_salt: bytes = ZERO16
    file_iv: bytes = ZERO16
    file_password_check: bytes = ZERO32
    content_hash: bytes = ZERO32
    file_name: str = ""
    original_path: str = ""

    def pack(self) -> bytes:
        """Kiểm tra giới hạn độ dài chuỗi/trường khóa và đóng gói thành đúng 1024 byte."""
        name = self.file_name.encode("utf-8")
        path = self.original_path.encode("utf-8")
        if len(name) > MAX_NAME_BYTES:
            raise LimitError(f"Tên file dài {len(name)} byte, tối đa {MAX_NAME_BYTES}")
        if len(path) > MAX_PATH_BYTES:
            raise LimitError(f"Đường dẫn dài {len(path)} byte, tối đa {MAX_PATH_BYTES}")
        _need_len("file_salt", self.file_salt, 16)
        _need_len("file_iv", self.file_iv, 16)
        _need_len("file_password_check", self.file_password_check, 32)
        _need_len("content_hash", self.content_hash, 32)
        return struct.pack(
            FULL_ENTRY_FMT,
            self.state,
            self.protection_mode,
            self.attributes,
            self.data_offset,
            self.stored_size,
            self.original_size,
            self.created_time,
            self.modified_time,
            self.accessed_time,
            self.file_salt,
            self.file_iv,
            self.file_password_check,
            self.content_hash,
            name,
            path,
        )

    @classmethod
    def unpack(cls, raw: bytes) -> "FullEntry":
        """Giải mã 1024 byte nhị phân thành đối tượng FullEntry."""
        if len(raw) != FULL_ENTRY_SIZE:
            raise FormatError(f"Mục đầy đủ phải dài {FULL_ENTRY_SIZE} byte")
        (
            state,
            mode,
            attrs,
            data_off,
            stored,
            original,
            ctime,
            mtime,
            atime,
            salt,
            iv,
            pw_check,
            content_hash,
            name,
            path,
        ) = struct.unpack(FULL_ENTRY_FMT, raw)
        return cls(
            state=state,
            protection_mode=mode,
            attributes=attrs,
            data_offset=data_off,
            stored_size=stored,
            original_size=original,
            created_time=ctime,
            modified_time=mtime,
            accessed_time=atime,
            file_salt=salt,
            file_iv=iv,
            file_password_check=pw_check,
            content_hash=content_hash,
            file_name=_decode(name),
            original_path=_decode(path),
        )


# ---------------------------------------------------------------------------
# Vùng mã hóa của file USB (sau khi giải mã): 80 byte đầu + 127 mục đầy đủ
# ---------------------------------------------------------------------------
@dataclass
class UsbInner:
    """Phần đầu 80 byte bên trong vùng mã hóa của file USB dùng để đối chiếu DRI-USB."""

    volume_id: bytes
    machine_id_hash: bytes = ZERO32
    header_hash: bytes = ZERO32


def pack_usb_plain(inner: UsbInner, entries: list[FullEntry]) -> bytes:
    """Ghép UsbInner (80 byte) và 127 FullEntry thành vùng plaintext chuẩn bị mã hóa vào USB."""
    if len(entries) != MAX_FILES:
        raise FormatError(f"Cần đúng {MAX_FILES} mục (nhận {len(entries)})")
    _need_len("volume_id", inner.volume_id, 16)
    _need_len("machine_id_hash", inner.machine_id_hash, 32)
    _need_len("header_hash", inner.header_hash, 32)
    head = struct.pack(
        USB_INNER_HEADER_FMT,
        inner.volume_id,
        inner.machine_id_hash,
        inner.header_hash,
    )
    return head + b"".join(e.pack() for e in entries)


def unpack_usb_plain(raw: bytes) -> tuple[UsbInner, list[FullEntry]]:
    """Tách dữ liệu đã giải mã của file USB thành (UsbInner, danh sách 127 FullEntry)."""
    if len(raw) != USB_PLAIN_SIZE:
        raise FormatError(f"Vùng mã hóa USB phải dài {USB_PLAIN_SIZE} byte (nhận {len(raw)})")
    volume_id, machine_hash, header_hash = struct.unpack(
        USB_INNER_HEADER_FMT, raw[:USB_INNER_HEADER_SIZE]
    )
    entries = [
        FullEntry.unpack(
            raw[
                USB_INNER_HEADER_SIZE + i * FULL_ENTRY_SIZE :
                USB_INNER_HEADER_SIZE + (i + 1) * FULL_ENTRY_SIZE
            ]
        )
        for i in range(MAX_FILES)
    ]
    return UsbInner(volume_id, machine_hash, header_hash), entries
