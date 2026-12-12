"""Các thao tác chính trên volume đang mở (tài liệu thiết kế, mục 6.3, 6.4, 6.8).

- list_files: liệt kê các tập tin đang dùng (chức năng B/3).
- import_file: đưa tập tin từ ngoài vào MyFS, giữ nguyên thuộc tính và đường dẫn gốc (B/6).
- export_file: xuất tập tin từ MyFS ra ngoài, xác thực SHA-256 và khôi phục thuộc tính (B/6).
- set_file_password: đặt hoặc đổi mật khẩu riêng cho tập tin và mã hóa lại hoàn toàn (B/4, B/5).
"""
from __future__ import annotations

from collections.abc import Callable
import ctypes
import hashlib
import os
import stat
import tempfile

from .constants import (
    BLOCK_ALIGN,
    DATA_REGION_OFFSET,
    IMPORTANT_FILE_LIMIT,
    MAX_FILE_SIZE,
    MAX_FILES,
    MAX_NAME_BYTES,
    MAX_PATH_BYTES,
    MODE_FILE_KEY,
    MODE_PLAIN,
    MODE_VOLUME_KEY,
    SALT_SIZE,
    STATE_DELETED,
    STATE_EMPTY,
    STATE_USED,
)
from .crypto_layer import (
    KdfParams,
    add_random_padding,
    check_equal,
    decrypt,
    derive_keys,
    encrypt,
    random_bytes,
    sha256,
    strip_padding,
)
from .errors import FormatError, IntegrityError, LimitError, MyFSError, WrongPasswordError
from .structs import ZERO16, ZERO32, FullEntry, PublicEntry, align_up
from .volume import Volume

_CHUNK_SIZE = 4 * 1024 * 1024       # 4 MiB cho đọc/ghi file lớn theo luồng để tiết kiệm RAM
_WIPE_CHUNK_SIZE = 1 * 1024 * 1024  # 1 MiB cho mỗi lần ghi đè ngẫu nhiên khối dữ liệu cũ
# Các cờ thuộc tính Windows an toàn khi khôi phục (ReadOnly, Hidden, System, Archive, NotContentIndexed)
_WIN_RESTORE_ATTR_MASK = 0x0001 | 0x0002 | 0x0004 | 0x0020 | 0x2000


def _volume_kdf(volume: Volume) -> KdfParams:
    """Trích xuất cấu hình KDF đang lưu trong header của volume."""
    return KdfParams(
        kdf_id=volume.header.kdf_id,
        param1=volume.header.kdf_param1,
        param2=volume.header.kdf_param2,
        param3=volume.header.kdf_param3,
    )


def _require_open_volume(volume: Volume) -> None:
    """Kiểm tra volume còn đang mở và giữ volume_key trong bộ nhớ."""
    if not volume.volume_key:
        raise MyFSError("Volume đã đóng hoặc chưa được mở")


def _validate_used_entry(volume: Volume, index: int) -> FullEntry:
    """Xác nhận chỉ số hợp lệ (0..126) và mục đó đang ở trạng thái STATE_USED."""
    if not (0 <= index < MAX_FILES):
        raise MyFSError(f"Chỉ số mục không hợp lệ: {index} (hợp lệ: 0..{MAX_FILES - 1})")
    entry = volume.full_entries[index]
    if entry.state != STATE_USED:
        raise MyFSError(f"Mục #{index} không ở trạng thái đang dùng")
    return entry


def _next_data_offset(volume: Volume) -> int:
    """Tính offset nối đuôi tiếp theo (tính từ DATA_REGION_OFFSET, căn bội số 512 byte) trong DRI."""
    if not os.path.isfile(volume.dri_path):
        raise MyFSError(f"Không tìm thấy file DRI: {volume.dri_path}")
    dri_size = os.path.getsize(volume.dri_path)
    if dri_size < DATA_REGION_OFFSET:
        raise FormatError(
            f"File DRI quá nhỏ ({dri_size} byte), tối thiểu {DATA_REGION_OFFSET} byte"
        )

    max_end = dri_size - DATA_REGION_OFFSET
    for entry in volume.public_entries:
        if entry.state != STATE_EMPTY and entry.stored_size > 0:
            end = entry.data_offset + align_up(entry.stored_size)
            if end > max_end:
                max_end = end
    for entry in volume.full_entries:
        if entry.state != STATE_EMPTY and entry.stored_size > 0:
            end = entry.data_offset + align_up(entry.stored_size)
            if end > max_end:
                max_end = end

    return align_up(max_end, BLOCK_ALIGN)


def _write_data_block_to_dri(dri_path: str, data_offset: int, payload: bytes) -> None:
    """Ghi khối dữ liệu payload tại data_offset và đệm byte 0 cho tròn bội số 512 byte, rồi fsync."""
    abs_offset = DATA_REGION_OFFSET + data_offset
    padded_len = align_up(len(payload), BLOCK_ALIGN)
    pad_len = padded_len - len(payload)

    with open(dri_path, "r+b") as f:
        f.seek(abs_offset)
        if payload:
            f.write(payload)
        if pad_len:
            f.write(bytes(pad_len))
        f.flush()
        os.fsync(f.fileno())


def _stream_plain_to_dri_and_hash(
    src_path: str,
    dri_path: str,
    data_offset: int,
    expected_size: int,
) -> bytes:
    """Ghi thẳng file chế độ 0 theo từng chunk vào DRI để tiết kiệm RAM, đồng thời tính SHA-256."""
    abs_offset = DATA_REGION_OFFSET + data_offset
    padded_len = align_up(expected_size, BLOCK_ALIGN)
    pad_len = padded_len - expected_size
    digest = hashlib.sha256()
    written = 0

    with open(src_path, "rb") as src, open(dri_path, "r+b") as dst:
        dst.seek(abs_offset)
        while True:
            chunk = src.read(_CHUNK_SIZE)
            if not chunk:
                break
            digest.update(chunk)
            dst.write(chunk)
            written += len(chunk)
        if written != expected_size:
            raise MyFSError(
                f"Kích thước file nguồn thay đổi trong lúc đọc ({written} != {expected_size})"
            )
        if pad_len:
            dst.write(bytes(pad_len))
        dst.flush()
        os.fsync(dst.fileno())

    return digest.digest()


def _secure_erase_old_block(
    volume: Volume,
    skip_index: int,
    data_offset: int,
    stored_size: int,
) -> None:
    """Ghi đè dữ liệu ngẫu nhiên lên khối cũ trong DRI sau khi khối mới đã được lưu an toàn.

    Bỏ qua nếu khối cũ có vùng chồng lấn với mục khác (không phải skip_index) đang dùng/đã xóa.
    """
    if stored_size <= 0 or not os.path.isfile(volume.dri_path):
        return
    erase_len = align_up(stored_size, BLOCK_ALIGN)
    start = data_offset
    end = data_offset + erase_len

    for i, entry in enumerate(volume.full_entries):
        if i == skip_index or entry.state == STATE_EMPTY or entry.stored_size <= 0:
            continue
        other_start = entry.data_offset
        other_end = entry.data_offset + align_up(entry.stored_size, BLOCK_ALIGN)
        if start < other_end and other_start < end:
            return

    dri_size = os.path.getsize(volume.dri_path)
    abs_start = DATA_REGION_OFFSET + start
    if abs_start >= dri_size:
        return
    to_erase = min(erase_len, dri_size - abs_start)

    with open(volume.dri_path, "r+b") as f:
        f.seek(abs_start)
        remaining = to_erase
        while remaining > 0:
            step = min(remaining, _WIPE_CHUNK_SIZE)
            f.write(random_bytes(step))
            remaining -= step
        f.flush()
        os.fsync(f.fileno())


def _read_dri_block(dri_path: str, data_offset: int, stored_size: int) -> bytes:
    """Đọc chính xác stored_size byte của một khối dữ liệu từ file DRI."""
    if data_offset < 0 or stored_size < 0:
        raise IntegrityError("Vị trí hoặc kích thước khối dữ liệu không hợp lệ")
    if not os.path.isfile(dri_path):
        raise MyFSError(f"Không tìm thấy file DRI: {dri_path}")

    dri_size = os.path.getsize(dri_path)
    abs_start = DATA_REGION_OFFSET + data_offset
    if abs_start + stored_size > dri_size:
        raise IntegrityError(
            "Khối dữ liệu vượt quá kích thước file DRI (file bị hỏng hoặc bị cắt)"
        )

    with open(dri_path, "rb") as f:
        f.seek(abs_start)
        blob = f.read(stored_size)
    if len(blob) != stored_size:
        raise IntegrityError("Không đọc đủ dữ liệu từ file DRI")
    return blob


def _unique_path(directory: str, filename: str) -> str:
    """Sinh đường dẫn mới không trùng tên theo dạng 'ten (1).ext' trong directory."""
    stem, ext = os.path.splitext(filename)
    counter = 1
    while True:
        candidate = os.path.join(directory, f"{stem} ({counter}){ext}")
        if not os.path.exists(candidate):
            return candidate
        counter += 1


def _resolve_output_path(
    target_dir: str,
    file_name: str,
    on_conflict: str | Callable[[str], str],
) -> str:
    """Xác định đường dẫn file xuất ra và xử lý xung đột nếu file đích đã tồn tại."""
    candidate = os.path.join(target_dir, file_name)
    if not os.path.exists(candidate):
        return candidate

    action = on_conflict(candidate) if callable(on_conflict) else on_conflict
    if action == "overwrite":
        return candidate
    if action == "rename":
        return _unique_path(target_dir, file_name)
    if action == "cancel":
        raise MyFSError(f"Đã hủy export vì file đã tồn tại: {candidate}")
    if action == "error":
        raise FileExistsError(f"File đích đã tồn tại: {candidate}")
    raise ValueError(f"Hành động xử lý trùng file không hợp lệ: {action}")


def _restore_metadata(out_path: str, entry: FullEntry) -> None:
    """Khôi phục dấu thời gian (atime/mtime) và thuộc tính hệ thống gốc (best-effort)."""
    if entry.accessed_time > 0 and entry.modified_time > 0:
        try:
            os.utime(out_path, ns=(entry.accessed_time, entry.modified_time))
        except OSError:
            pass

    if entry.attributes <= 0:
        return

    is_posix_mode = (entry.attributes & 0o170000) == stat.S_IFREG
    if os.name == "posix" and is_posix_mode:
        try:
            os.chmod(out_path, stat.S_IMODE(entry.attributes))
        except OSError:
            pass
    elif os.name == "nt" and not is_posix_mode:
        win_attrs = entry.attributes & _WIN_RESTORE_ATTR_MASK
        if win_attrs:
            try:
                ctypes.windll.kernel32.SetFileAttributesW(out_path, win_attrs)
            except (AttributeError, OSError):
                pass


def _write_temp_and_replace(target_dir: str, out_path: str, data: bytes) -> None:
    """Ghi dữ liệu ra file tạm trong target_dir, fsync rồi đổi tên nguyên tử sang out_path."""
    fd, tmp_path = tempfile.mkstemp(prefix=".myfs_exp_", suffix=".tmp", dir=target_dir)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, out_path)
    except BaseException:
        if os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except OSError:
                pass
        raise


def list_files(volume: Volume) -> list[dict]:
    """Liệt kê tất cả các tập tin đang dùng (STATE_USED) trong volume (chức năng B/3)."""
    result: list[dict] = []
    for index, entry in enumerate(volume.full_entries):
        if entry.state != STATE_USED:
            continue
        result.append(
            {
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
        )
    return result


def import_file(
    volume: Volume,
    src_path: str,
    protection_mode: int = MODE_VOLUME_KEY,
    file_password: str | None = None,
    *,
    confirm_reuse_deleted: Callable[[int, str], bool] | None = None,
    allow_reuse_deleted: bool = False,
) -> int:
    """Đưa tập tin từ bên ngoài vào MyFS, trả về chỉ số mục được cấp phát (chức năng B/6).

    Quy tắc bảo vệ và giới hạn:
      - File > 1000MB bị từ chối (LimitError).
      - File > 100MB tự động chuyển sang chế độ 0 (không mã hóa).
      - Ưu tiên dùng mục STATE_EMPTY; chỉ dùng lại mục STATE_DELETED khi hết mục trống
        và được xác nhận qua confirm_reuse_deleted hoặc allow_reuse_deleted=True.
      - Thứ tự ghi an toàn: khối dữ liệu DRI -> bảng DRI -> file USB cuối cùng.
    """
    _require_open_volume(volume)

    if not os.path.isfile(src_path):
        raise FileNotFoundError(f"Không tìm thấy tập tin nguồn: {src_path}")

    abs_src = os.path.abspath(src_path)
    file_name = os.path.basename(abs_src)
    original_path = os.path.dirname(abs_src)

    if len(file_name.encode("utf-8")) > MAX_NAME_BYTES:
        raise LimitError(f"Tên file vượt quá giới hạn {MAX_NAME_BYTES} byte UTF-8")
    if len(original_path.encode("utf-8")) > MAX_PATH_BYTES:
        raise LimitError(f"Đường dẫn gốc vượt quá giới hạn {MAX_PATH_BYTES} byte UTF-8")

    st = os.stat(abs_src)
    original_size = st.st_size
    if original_size > MAX_FILE_SIZE:
        raise LimitError(
            f"Kích thước file ({original_size} byte) vượt quá giới hạn {MAX_FILE_SIZE} byte (1000MB)"
        )

    if protection_mode not in (MODE_PLAIN, MODE_VOLUME_KEY, MODE_FILE_KEY):
        raise ValueError(f"Chế độ bảo vệ không hợp lệ: {protection_mode}")

    # File > 100MB là file không quan trọng: tự động dùng chế độ 0 (không mã hóa)
    effective_mode = MODE_PLAIN if original_size > IMPORTANT_FILE_LIMIT else protection_mode
    if effective_mode == MODE_FILE_KEY and not file_password:
        raise ValueError("Chế độ 2 yêu cầu mật khẩu riêng cho tập tin")

    # Tìm slot: ưu tiên mục trống (STATE_EMPTY), chỉ dùng lại mục đã xóa khi hết mục trống
    slot_idx: int | None = None
    for idx, entry in enumerate(volume.full_entries):
        if entry.state == STATE_EMPTY:
            slot_idx = idx
            break

    if slot_idx is None:
        for idx, entry in enumerate(volume.full_entries):
            if entry.state == STATE_DELETED:
                deleted_name = entry.file_name or f"#{idx}"
                if confirm_reuse_deleted is not None:
                    if not confirm_reuse_deleted(idx, deleted_name):
                        raise LimitError(
                            "Đã hủy import do hết mục trống và không đồng ý dùng lại mục đã xóa"
                        )
                elif not allow_reuse_deleted:
                    raise LimitError(
                        "Volume đã hết mục trống (chỉ còn mục đã xóa; cần xác nhận để dùng lại)"
                    )
                slot_idx = idx
                break

    if slot_idx is None:
        raise LimitError(f"Volume đã đầy tối đa {MAX_FILES} tập tin")

    ctime = getattr(st, "st_ctime_ns", int(st.st_ctime * 1_000_000_000))
    mtime = getattr(st, "st_mtime_ns", int(st.st_mtime * 1_000_000_000))
    atime = getattr(st, "st_atime_ns", int(st.st_atime * 1_000_000_000))
    attrs = getattr(st, "st_file_attributes", st.st_mode)

    data_offset = _next_data_offset(volume)

    if effective_mode == MODE_PLAIN:
        content_hash = _stream_plain_to_dri_and_hash(
            abs_src, volume.dri_path, data_offset, original_size
        )
        stored_size = original_size
        file_salt = ZERO16
        file_iv = ZERO16
        file_pw_check = ZERO32
    else:
        with open(abs_src, "rb") as f:
            plain = f.read()
        if len(plain) != original_size:
            raise MyFSError(
                f"Kích thước file nguồn thay đổi trong lúc đọc ({len(plain)} != {original_size})"
            )
        content_hash = sha256(plain)
        padded = add_random_padding(plain)

        if effective_mode == MODE_VOLUME_KEY:
            file_salt = ZERO16
            file_pw_check = ZERO32
            file_iv, blob = encrypt(volume.volume_key, padded)
        else:
            file_salt = random_bytes(SALT_SIZE)
            file_key, file_pw_check = derive_keys(file_password, file_salt, _volume_kdf(volume))
            file_iv, blob = encrypt(file_key, padded)

        stored_size = len(blob)
        _write_data_block_to_dri(volume.dri_path, data_offset, blob)

    # Thứ tự ghi an toàn: dữ liệu DRI (ở trên) -> bảng DRI (+ bản sao) -> USB cuối cùng
    volume.public_entries[slot_idx] = PublicEntry(
        state=STATE_USED,
        data_offset=data_offset,
        stored_size=stored_size,
    )
    volume.sync_dri_tables()

    volume.full_entries[slot_idx] = FullEntry(
        state=STATE_USED,
        protection_mode=effective_mode,
        attributes=attrs,
        data_offset=data_offset,
        stored_size=stored_size,
        original_size=original_size,
        created_time=ctime,
        modified_time=mtime,
        accessed_time=atime,
        file_salt=file_salt,
        file_iv=file_iv,
        file_password_check=file_pw_check,
        content_hash=content_hash,
        file_name=file_name,
        original_path=original_path,
    )
    volume.save_usb()
    return slot_idx


def export_file(
    volume: Volume,
    index: int,
    dest_dir: str | None = None,
    file_password: str | None = None,
    restore_original_path: bool = False,
    *,
    on_conflict: str | Callable[[str], str] = "error",
    confirm_hash_mismatch: Callable[[bytes, bytes], bool] | None = None,
    ignore_hash_mismatch: bool = False,
) -> str:
    """Xuất tập tin từ MyFS ra ngoài, kiểm tra SHA-256 và khôi phục thuộc tính gốc.

    Trả về đường dẫn đầy đủ của tập tin đã được xuất ra đĩa.
    """
    _require_open_volume(volume)
    entry = _validate_used_entry(volume, index)

    if restore_original_path:
        if not entry.original_path or not os.path.isdir(entry.original_path):
            raise FileNotFoundError(
                f"Thư mục gốc không tồn tại để khôi phục: {entry.original_path!r}"
            )
        target_dir = entry.original_path
    else:
        target_dir = dest_dir if dest_dir is not None else "."
        if not os.path.isdir(target_dir):
            os.makedirs(target_dir, exist_ok=True)

    # Xác thực mật khẩu riêng của file trước khi đọc khối dữ liệu từ DRI
    file_key: bytes | None = None
    if entry.protection_mode == MODE_FILE_KEY:
        if not file_password:
            raise WrongPasswordError("Tập tin này yêu cầu mật khẩu riêng để export")
        file_key, pw_check = derive_keys(file_password, entry.file_salt, _volume_kdf(volume))
        if not check_equal(pw_check, entry.file_password_check):
            raise WrongPasswordError("Sai mật khẩu riêng của tập tin")
    elif entry.protection_mode not in (MODE_PLAIN, MODE_VOLUME_KEY):
        raise FormatError(f"Chế độ bảo vệ không hợp lệ: {entry.protection_mode}")

    # Xử lý trùng tên tại thư mục đích trước khi giải mã / chép dữ liệu
    out_path = _resolve_output_path(target_dir, entry.file_name, on_conflict)

    if entry.protection_mode == MODE_PLAIN:
        if not os.path.isfile(volume.dri_path):
            raise MyFSError(f"Không tìm thấy file DRI: {volume.dri_path}")
        dri_size = os.path.getsize(volume.dri_path)
        abs_start = DATA_REGION_OFFSET + entry.data_offset
        if entry.data_offset < 0 or abs_start + entry.stored_size > dri_size:
            raise IntegrityError("Khối dữ liệu vượt quá kích thước file DRI")
        if entry.stored_size != entry.original_size:
            raise IntegrityError("Kích thước khối chế độ 0 không khớp original_size")

        fd, tmp_path = tempfile.mkstemp(prefix=".myfs_exp_", suffix=".tmp", dir=target_dir)
        digest = hashlib.sha256()
        try:
            with os.fdopen(fd, "wb") as dst, open(volume.dri_path, "rb") as src:
                src.seek(abs_start)
                remaining = entry.stored_size
                while remaining > 0:
                    chunk = src.read(min(remaining, _CHUNK_SIZE))
                    if not chunk:
                        raise IntegrityError("Không đọc đủ dữ liệu từ file DRI")
                    digest.update(chunk)
                    dst.write(chunk)
                    remaining -= len(chunk)
                dst.flush()
                os.fsync(dst.fileno())

            actual_hash = digest.digest()
            if not check_equal(actual_hash, entry.content_hash):
                allow_bad = ignore_hash_mismatch or (
                    confirm_hash_mismatch is not None
                    and confirm_hash_mismatch(entry.content_hash, actual_hash)
                )
                if not allow_bad:
                    raise IntegrityError(
                        "SHA-256 nội dung không khớp content_hash (dữ liệu có thể đã bị hỏng)"
                    )
            os.replace(tmp_path, out_path)
        except BaseException:
            if os.path.exists(tmp_path):
                try:
                    os.remove(tmp_path)
                except OSError:
                    pass
            raise
    else:
        blob = _read_dri_block(volume.dri_path, entry.data_offset, entry.stored_size)
        enc_key = volume.volume_key if entry.protection_mode == MODE_VOLUME_KEY else file_key
        assert enc_key is not None
        padded = decrypt(enc_key, entry.file_iv, blob)
        plain = strip_padding(padded, entry.original_size)

        actual_hash = sha256(plain)
        if not check_equal(actual_hash, entry.content_hash):
            allow_bad = ignore_hash_mismatch or (
                confirm_hash_mismatch is not None
                and confirm_hash_mismatch(entry.content_hash, actual_hash)
            )
            if not allow_bad:
                raise IntegrityError(
                    "SHA-256 nội dung không khớp content_hash (dữ liệu có thể đã bị hỏng)"
                )
        _write_temp_and_replace(target_dir, out_path, plain)

    _restore_metadata(out_path, entry)
    return out_path


def set_file_password(
    volume: Volume,
    index: int,
    new_password: str,
    old_password: str | None = None,
) -> None:
    """Đặt hoặc đổi mật khẩu riêng cho 1 tập tin (chuyển sang chế độ 2, chức năng B/4 và B/5).

    Tập tin được giải mã, kiểm tra SHA-256, rồi mã hóa lại với salt mới, khóa mới,
    đệm ngẫu nhiên mới và nonce GCM mới tại vị trí nối đuôi mới trước khi ghi đè xóa khối cũ.
    """
    _require_open_volume(volume)
    if not new_password:
        raise ValueError("Mật khẩu mới của tập tin không được để trống")

    entry = _validate_used_entry(volume, index)
    if entry.original_size > IMPORTANT_FILE_LIMIT:
        raise LimitError(
            "Tập tin lớn hơn 100MB thuộc chế độ không mã hóa, không hỗ trợ đặt mật khẩu"
        )

    blob = _read_dri_block(volume.dri_path, entry.data_offset, entry.stored_size)

    if entry.protection_mode == MODE_PLAIN:
        if len(blob) != entry.original_size:
            raise IntegrityError("Kích thước khối chế độ 0 không khớp original_size")
        plain = blob
    elif entry.protection_mode == MODE_VOLUME_KEY:
        padded = decrypt(volume.volume_key, entry.file_iv, blob)
        plain = strip_padding(padded, entry.original_size)
    elif entry.protection_mode == MODE_FILE_KEY:
        if not old_password:
            raise WrongPasswordError("Cần nhập mật khẩu cũ của tập tin")
        old_key, old_check = derive_keys(old_password, entry.file_salt, _volume_kdf(volume))
        if not check_equal(old_check, entry.file_password_check):
            raise WrongPasswordError("Sai mật khẩu cũ của tập tin")
        padded = decrypt(old_key, entry.file_iv, blob)
        plain = strip_padding(padded, entry.original_size)
    else:
        raise FormatError(f"Chế độ bảo vệ không hợp lệ: {entry.protection_mode}")

    if not check_equal(sha256(plain), entry.content_hash):
        raise IntegrityError("SHA-256 nội dung hiện tại không khớp content_hash")

    # Sinh salt mới, khóa mới, đệm ngẫu nhiên mới và nonce GCM mới
    new_salt = random_bytes(SALT_SIZE)
    new_key, new_pw_check = derive_keys(new_password, new_salt, _volume_kdf(volume))
    new_padded = add_random_padding(plain)
    new_iv, new_blob = encrypt(new_key, new_padded)
    new_stored_size = len(new_blob)

    old_offset = entry.data_offset
    old_stored_size = entry.stored_size
    new_offset = _next_data_offset(volume)

    # Ghi khối mới ở cuối vùng dữ liệu -> cập nhật bảng DRI -> lưu USB -> mới xóa khối cũ
    _write_data_block_to_dri(volume.dri_path, new_offset, new_blob)

    volume.public_entries[index] = PublicEntry(
        state=STATE_USED,
        data_offset=new_offset,
        stored_size=new_stored_size,
    )
    volume.sync_dri_tables()

    volume.full_entries[index] = FullEntry(
        state=STATE_USED,
        protection_mode=MODE_FILE_KEY,
        attributes=entry.attributes,
        data_offset=new_offset,
        stored_size=new_stored_size,
        original_size=entry.original_size,
        created_time=entry.created_time,
        modified_time=entry.modified_time,
        accessed_time=entry.accessed_time,
        file_salt=new_salt,
        file_iv=new_iv,
        file_password_check=new_pw_check,
        content_hash=entry.content_hash,
        file_name=entry.file_name,
        original_path=entry.original_path,
    )
    volume.save_usb()

    _secure_erase_old_block(volume, index, old_offset, old_stored_size)
