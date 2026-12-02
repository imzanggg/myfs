"""Đọc/ghi các cấu trúc nhị phân của MyFS (tài liệu thiết kế, mục 4).

Mọi cấu trúc có kích thước cố định và dùng little-endian. Các lớp ở đây chỉ
chuyển đổi giữa đối tượng Python và bytes, không đụng đến file hay mật mã.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass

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

# Phát hiện ngay khi import nếu ai đó sửa nhầm chuỗi định dạng.
assert struct.calcsize(HEADER_FMT) == HEADER_SIZE
assert struct.calcsize(PUBLIC_ENTRY_FMT) == PUBLIC_ENTRY_SIZE
assert struct.calcsize(FULL_ENTRY_FMT) == FULL_ENTRY_SIZE
assert struct.calcsize(USB_INNER_HEADER_FMT) == USB_INNER_HEADER_SIZE
assert MAX_FILES * PUBLIC_ENTRY_SIZE <= PUBLIC_TABLE_SIZE

ZERO16 = bytes(16)
ZERO32 = bytes(32)


def align_up(n: int, align: int = BLOCK_ALIGN) -> int:
    """Làm tròn n lên bội số của align (dùng cho khối dữ liệu căn 512 byte)."""
    return (n + align - 1) // align * align


def _need_len(name: str, value: bytes, size: int) -> None:
    if len(value) != size:
        raise FormatError(f"{name} phải dài đúng {size} byte (nhận {len(value)})")


def _decode(raw: bytes) -> str:
    return raw.rstrip(b"\x00").decode("utf-8")


# ---------------------------------------------------------------------------
# Header của DRI (512 byte)
# ---------------------------------------------------------------------------
@dataclass
class Header:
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
        if len(raw) != HEADER_SIZE:
            raise FormatError(f"Header phải dài {HEADER_SIZE} byte (nhận {len(raw)})")
        (magic, version, max_files, volume_id, table_off, data_off, kdf_id, p1, p2, p3,
         salt, check, backup_header, backup_table) = struct.unpack(HEADER_FMT, raw)
        if magic != MAGIC_DRI:
            raise FormatError("Sai magic: đây không phải file MyFS.DRI")
        if version != VERSION:
            raise FormatError(f"Phiên bản định dạng không hỗ trợ: {version}")
        return cls(
            volume_id=volume_id, volume_salt=salt, password_check=check,
            kdf_id=kdf_id, kdf_param1=p1, kdf_param2=p2, kdf_param3=p3,
            version=version, max_files=max_files,
            public_table_offset=table_off, data_region_offset=data_off,
            backup_header_offset=backup_header, backup_table_offset=backup_table,
        )


# ---------------------------------------------------------------------------
# Mục công khai trong DRI (32 byte)
# ---------------------------------------------------------------------------
@dataclass
class PublicEntry:
    state: int = STATE_EMPTY
    data_offset: int = 0     # tính từ đầu vùng dữ liệu, bội số của 512
    stored_size: int = 0     # số byte thật của khối (đã gồm thẻ GCM nếu mã hóa)

    def pack(self) -> bytes:
        return struct.pack(PUBLIC_ENTRY_FMT, self.state, self.data_offset, self.stored_size)

    @classmethod
    def unpack(cls, raw: bytes) -> "PublicEntry":
        if len(raw) != PUBLIC_ENTRY_SIZE:
            raise FormatError(f"Mục công khai phải dài {PUBLIC_ENTRY_SIZE} byte")
        state, data_offset, stored_size = struct.unpack(PUBLIC_ENTRY_FMT, raw)
        return cls(state, data_offset, stored_size)


def pack_public_table(entries: list[PublicEntry]) -> bytes:
    """127 mục công khai -> vùng 4096 byte (đệm 0 ở cuối)."""
    if len(entries) != MAX_FILES:
        raise FormatError(f"Cần đúng {MAX_FILES} mục (nhận {len(entries)})")
    body = b"".join(e.pack() for e in entries)
    return body + bytes(PUBLIC_TABLE_SIZE - len(body))


def unpack_public_table(raw: bytes) -> list[PublicEntry]:
    if len(raw) != PUBLIC_TABLE_SIZE:
        raise FormatError(f"Bảng công khai phải dài {PUBLIC_TABLE_SIZE} byte")
    return [
        PublicEntry.unpack(raw[i * PUBLIC_ENTRY_SIZE:(i + 1) * PUBLIC_ENTRY_SIZE])
        for i in range(MAX_FILES)
    ]


# ---------------------------------------------------------------------------
# Mục đầy đủ trong USB (1024 byte)
# ---------------------------------------------------------------------------
@dataclass
class FullEntry:
    state: int = STATE_EMPTY
    protection_mode: int = 0
    attributes: int = 0
    data_offset: int = 0
    stored_size: int = 0
    original_size: int = 0
    created_time: int = 0     # nano giây từ Unix epoch
    modified_time: int = 0
    accessed_time: int = 0
    file_salt: bytes = ZERO16
    file_iv: bytes = ZERO16
    file_password_check: bytes = ZERO32
    content_hash: bytes = ZERO32
    file_name: str = ""
    original_path: str = ""

    def pack(self) -> bytes:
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
            self.state, self.protection_mode, self.attributes,
            self.data_offset, self.stored_size, self.original_size,
            self.created_time, self.modified_time, self.accessed_time,
            self.file_salt, self.file_iv, self.file_password_check, self.content_hash,
            name, path,
        )

    @classmethod
    def unpack(cls, raw: bytes) -> "FullEntry":
        if len(raw) != FULL_ENTRY_SIZE:
            raise FormatError(f"Mục đầy đủ phải dài {FULL_ENTRY_SIZE} byte")
        (state, mode, attrs, data_off, stored, original, ctime, mtime, atime,
         salt, iv, pw_check, content_hash, name, path) = struct.unpack(FULL_ENTRY_FMT, raw)
        return cls(
            state=state, protection_mode=mode, attributes=attrs,
            data_offset=data_off, stored_size=stored, original_size=original,
            created_time=ctime, modified_time=mtime, accessed_time=atime,
            file_salt=salt, file_iv=iv, file_password_check=pw_check,
            content_hash=content_hash,
            file_name=_decode(name), original_path=_decode(path),
        )


# ---------------------------------------------------------------------------
# Vùng mã hóa của file USB (sau khi giải mã): 80 byte đầu + 127 mục đầy đủ
# ---------------------------------------------------------------------------
@dataclass
class UsbInner:
    volume_id: bytes
    machine_id_hash: bytes = ZERO32
    header_hash: bytes = ZERO32


def pack_usb_plain(inner: UsbInner, entries: list[FullEntry]) -> bytes:
    if len(entries) != MAX_FILES:
        raise FormatError(f"Cần đúng {MAX_FILES} mục (nhận {len(entries)})")
    _need_len("volume_id", inner.volume_id, 16)
    _need_len("machine_id_hash", inner.machine_id_hash, 32)
    _need_len("header_hash", inner.header_hash, 32)
    head = struct.pack(USB_INNER_HEADER_FMT, inner.volume_id, inner.machine_id_hash, inner.header_hash)
    return head + b"".join(e.pack() for e in entries)


def unpack_usb_plain(raw: bytes) -> tuple[UsbInner, list[FullEntry]]:
    if len(raw) != USB_PLAIN_SIZE:
        raise FormatError(f"Vùng mã hóa USB phải dài {USB_PLAIN_SIZE} byte (nhận {len(raw)})")
    volume_id, machine_hash, header_hash = struct.unpack(
        USB_INNER_HEADER_FMT, raw[:USB_INNER_HEADER_SIZE]
    )
    entries = [
        FullEntry.unpack(
            raw[USB_INNER_HEADER_SIZE + i * FULL_ENTRY_SIZE:
                USB_INNER_HEADER_SIZE + (i + 1) * FULL_ENTRY_SIZE]
        )
        for i in range(MAX_FILES)
    ]
    return UsbInner(volume_id, machine_hash, header_hash), entries
