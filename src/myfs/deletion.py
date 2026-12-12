"""Xóa thường, xóa vĩnh viễn và phục hồi tập tin trong MyFS (tài liệu thiết kế, mục 6.5 - 6.7).

Chu trình chuyển trạng thái của một mục tập tin:

    TRỐNG --import--> ĐANG DÙNG --xóa thường--> ĐÃ XÓA --phục hồi--> ĐANG DÙNG
                          |                        |
                          +-- xóa vĩnh viễn -------+--> TRỐNG (dữ liệu bị ghi đè)

- delete_file:           chỉ đổi trạng thái sang ĐÃ XÓA, giữ nguyên dữ liệu để phục hồi được (B/7).
- permanent_delete_file: ghi đè khối dữ liệu bằng byte ngẫu nhiên và xóa sạch metadata, không phục hồi được.
- list_deleted_files:    liệt kê các mục đang ở trạng thái ĐÃ XÓA (còn khả năng phục hồi).
- recover_file:          kiểm tra toàn vẹn (GCM + SHA-256) và không chồng lấn trước khi khôi phục ĐANG DÙNG.

Thứ tự ghi luôn là: bảng công khai DRI (và bản sao) trước, file USB sau cùng vì USB là bản chuẩn.
Nếu mất điện giữa chừng thì lần mở sau, quy tắc "USB thắng" sẽ tự đồng bộ lại bảng DRI.
"""
from __future__ import annotations

import hashlib
import os

from .constants import (
    DATA_REGION_OFFSET,
    MAX_FILES,
    MODE_FILE_KEY,
    MODE_PLAIN,
    MODE_VOLUME_KEY,
    STATE_DELETED,
    STATE_EMPTY,
    STATE_USED,
)
from .crypto_layer import (
    check_equal,
    decrypt,
    derive_keys,
    random_bytes,
    sha256,
    strip_padding,
)
from .errors import FormatError, IntegrityError, MyFSError, WrongPasswordError
from .operations import (
    _CHUNK_SIZE,
    _WIPE_CHUNK_SIZE,
    _read_dri_block,
    _require_open_volume,
    _volume_kdf,
)
from .structs import FullEntry, PublicEntry, align_up
from .volume import Volume

_STATE_TEXT = {
    STATE_EMPTY: "đang trống",
    STATE_USED: "đang dùng",
    STATE_DELETED: "đã xóa",
}


# ---------------------------------------------------------------------------
# Hàm nội bộ dùng chung
# ---------------------------------------------------------------------------
def _get_entry(volume: Volume, index: int, allowed: set[int], action: str) -> FullEntry:
    """Kiểm tra chỉ số hợp lệ (0..126) và trạng thái mục nằm trong tập allowed."""
    if not (0 <= index < MAX_FILES):
        raise MyFSError(f"Chỉ số mục không hợp lệ: {index} (hợp lệ: 0..{MAX_FILES - 1})")
    entry = volume.full_entries[index]
    if entry.state not in allowed:
        state_text = _STATE_TEXT.get(entry.state, f"trạng thái {entry.state}")
        raise MyFSError(f"Không thể {action}: mục #{index} {state_text}")
    return entry


def _set_state(volume: Volume, index: int, new_state: int) -> None:
    """Cập nhật trạng thái của mục đồng thời ở bảng đầy đủ (USB) và bảng công khai (DRI)."""
    full = volume.full_entries[index]
    full.state = new_state
    volume.public_entries[index] = PublicEntry(
        state=new_state,
        data_offset=full.data_offset,
        stored_size=full.stored_size,
    )


def _commit(volume: Volume) -> None:
    """Lưu bảng công khai xuống DRI (chính + bản sao) trước, rồi lưu USB sau cùng."""
    volume.sync_dri_tables()
    volume.save_usb()


def _block_range(entry: FullEntry) -> tuple[int, int]:
    """Trả về khoảng [start, end) của khối dữ liệu trong vùng DATA_REGION, đã căn 512 byte."""
    return entry.data_offset, entry.data_offset + align_up(entry.stored_size)


def _overlaps_other(volume: Volume, index: int, states: set[int]) -> bool:
    """Kiểm tra khối của mục `index` có chồng lấn vùng đĩa với mục khác thuộc `states` không."""
    entry = volume.full_entries[index]
    if entry.stored_size <= 0:
        return False
    start, end = _block_range(entry)
    for i, other in enumerate(volume.full_entries):
        if i == index or other.state not in states or other.stored_size <= 0:
            continue
        other_start, other_end = _block_range(other)
        if start < other_end and other_start < end:
            return True
    return False


def _describe(index: int, entry: FullEntry) -> dict:
    """Chuyển FullEntry thành dictionary hiển thị (cùng cấu trúc với operations.list_files)."""
    return {
        "index": index,
        "file_name": entry.file_name,
        "original_size": entry.original_size,
        "stored_size": entry.stored_size,
        "protection_mode": entry.protection_mode,
        "original_path": entry.original_path,
        "attributes": entry.attributes,
        "created_time": entry.created_time,
        "modified_time": entry.modified_time,
        "accessed_time": entry.accessed_time,
    }


# ---------------------------------------------------------------------------
# Xóa thường (có thể phục hồi)
# ---------------------------------------------------------------------------
def delete_file(volume: Volume, index: int) -> None:
    """Xóa thường: chuyển ĐANG DÙNG -> ĐÃ XÓA, giữ nguyên khối dữ liệu và thông tin giải mã.

    Nhờ không ghi đè dữ liệu nên tập tin vẫn có thể được khôi phục qua recover_file (B/7).
    """
    _require_open_volume(volume)
    _get_entry(volume, index, {STATE_USED}, "xóa")
    _set_state(volume, index, STATE_DELETED)
    _commit(volume)


def list_deleted_files(volume: Volume) -> list[dict]:
    """Liệt kê tất cả các mục đang ở trạng thái ĐÃ XÓA để người dùng chọn phục hồi."""
    return [
        _describe(index, entry)
        for index, entry in enumerate(volume.full_entries)
        if entry.state == STATE_DELETED
    ]


# ---------------------------------------------------------------------------
# Xóa vĩnh viễn (không phục hồi được)
# ---------------------------------------------------------------------------
def _wipe_block(volume: Volume, index: int) -> bool:
    """Ghi đè ngẫu nhiên toàn bộ khối dữ liệu của mục trong DRI.

    Trả về False (và không ghi đè) nếu khối chồng lấn với một mục khác đang dùng/đã xóa,
    nhằm tránh làm hỏng dữ liệu của tập tin khác.
    """
    entry = volume.full_entries[index]
    if entry.stored_size <= 0:
        return True
    if _overlaps_other(volume, index, {STATE_USED, STATE_DELETED}):
        return False
    if not os.path.isfile(volume.dri_path):
        raise MyFSError(f"Không tìm thấy file DRI: {volume.dri_path}")

    dri_size = os.path.getsize(volume.dri_path)
    abs_start = DATA_REGION_OFFSET + entry.data_offset
    if abs_start >= dri_size:
        return True  # Khối chưa từng được ghi thực xuống đĩa, không cần ghi đè
    remaining = min(align_up(entry.stored_size), dri_size - abs_start)

    with open(volume.dri_path, "r+b") as f:
        f.seek(abs_start)
        while remaining > 0:
            step = min(remaining, _WIPE_CHUNK_SIZE)
            f.write(random_bytes(step))
            remaining -= step
        f.flush()
        os.fsync(f.fileno())
    return True


def permanent_delete_file(volume: Volume, index: int) -> bool:
    """Xóa vĩnh viễn một mục ĐANG DÙNG hoặc ĐÃ XÓA. Trả về True nếu đã ghi đè khối dữ liệu.

    Thực hiện theo 3 bước an toàn khi mất điện:
      1. Nếu đang dùng -> chuyển sang ĐÃ XÓA và commit để ngừng phục vụ file.
      2. Ghi đè khối dữ liệu trong DRI bằng byte ngẫu nhiên (_wipe_block).
      3. Đặt lại toàn bộ metadata của mục về rỗng (STATE_EMPTY) rồi commit.

    Nếu mất điện giữa bước 1 và 3 thì mục vẫn ở ĐÃ XÓA; khi gọi recover_file,
    bước kiểm tra GCM/SHA-256 sẽ phát hiện dữ liệu đã hỏng và từ chối phục hồi.
    """
    _require_open_volume(volume)
    entry = _get_entry(volume, index, {STATE_USED, STATE_DELETED}, "xóa vĩnh viễn")

    if entry.state == STATE_USED:
        _set_state(volume, index, STATE_DELETED)
        _commit(volume)

    wiped = _wipe_block(volume, index)

    volume.full_entries[index] = FullEntry()
    volume.public_entries[index] = PublicEntry()
    _commit(volume)
    return wiped


# ---------------------------------------------------------------------------
# Phục hồi tập tin đã xóa thường
# ---------------------------------------------------------------------------
def _hash_plain_block(dri_path: str, entry: FullEntry) -> bytes:
    """Tính SHA-256 theo luồng cho khối chế độ 0 (không mã hóa) trong DRI để tiết kiệm RAM."""
    if entry.stored_size != entry.original_size:
        raise IntegrityError("Kích thước khối không khớp original_size")
    if entry.data_offset < 0:
        raise IntegrityError("Vị trí khối dữ liệu không hợp lệ")
    dri_size = os.path.getsize(dri_path)
    abs_start = DATA_REGION_OFFSET + entry.data_offset
    if abs_start + entry.stored_size > dri_size:
        raise IntegrityError("Khối dữ liệu vượt quá kích thước file DRI")

    digest = hashlib.sha256()
    with open(dri_path, "rb") as f:
        f.seek(abs_start)
        remaining = entry.stored_size
        while remaining > 0:
            chunk = f.read(min(remaining, _CHUNK_SIZE))
            if not chunk:
                raise IntegrityError("Không đọc đủ dữ liệu từ file DRI")
            digest.update(chunk)
            remaining -= len(chunk)
    return digest.digest()


def _verify_block(volume: Volume, entry: FullEntry, file_password: str | None) -> None:
    """Xác minh dữ liệu của mục ĐÃ XÓA vẫn còn nguyên vẹn (GCM + SHA-256)."""
    mode = entry.protection_mode
    key: bytes | None = None

    if mode == MODE_FILE_KEY:
        if not file_password:
            raise WrongPasswordError("Tập tin này yêu cầu mật khẩu riêng để phục hồi")
        key, pw_check = derive_keys(file_password, entry.file_salt, _volume_kdf(volume))
        if not check_equal(pw_check, entry.file_password_check):
            raise WrongPasswordError("Sai mật khẩu riêng của tập tin")
    elif mode == MODE_VOLUME_KEY:
        key = volume.volume_key
    elif mode != MODE_PLAIN:
        raise FormatError(f"Chế độ bảo vệ không hợp lệ: {mode}")

    try:
        if mode == MODE_PLAIN:
            actual_hash = _hash_plain_block(volume.dri_path, entry)
        else:
            assert key is not None
            blob = _read_dri_block(volume.dri_path, entry.data_offset, entry.stored_size)
            plain = strip_padding(decrypt(key, entry.file_iv, blob), entry.original_size)
            actual_hash = sha256(plain)
    except IntegrityError as exc:
        raise IntegrityError(
            f"Không thể phục hồi: dữ liệu đã bị ghi đè hoặc hư hỏng ({exc})"
        ) from exc

    if not check_equal(actual_hash, entry.content_hash):
        raise IntegrityError(
            "Không thể phục hồi: SHA-256 không khớp, dữ liệu đã bị ghi đè hoặc hư hỏng"
        )


def recover_file(volume: Volume, index: int, file_password: str | None = None) -> None:
    """Phục hồi mục ĐÃ XÓA về ĐANG DÙNG nếu khối dữ liệu còn nguyên vẹn và không chồng lấn.

    Ném IntegrityError nếu dữ liệu bị ghi đè/chồng lấn, hoặc WrongPasswordError nếu sai
    mật khẩu riêng (chế độ 2). Khi thất bại, trạng thái mục vẫn giữ nguyên là ĐÃ XÓA.
    """
    _require_open_volume(volume)
    entry = _get_entry(volume, index, {STATE_DELETED}, "phục hồi")

    if _overlaps_other(volume, index, {STATE_USED}):
        raise IntegrityError(
            "Không thể phục hồi: khối dữ liệu đã bị chồng lên khối của một file đang dùng"
        )

    _verify_block(volume, entry, file_password)

    _set_state(volume, index, STATE_USED)
    _commit(volume)
