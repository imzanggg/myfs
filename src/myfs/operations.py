"""Các thao tác trên volume đang mở (tài liệu thiết kế, mục 6.3 đến 6.8).

- Đã hiện thực: list_files (chức năng 3 của đề).
- TODO (người phụ trách thao tác file): import_file, export_file, set_file_password.
"""
from __future__ import annotations

from .constants import STATE_USED
from .volume import Volume


def list_files(volume: Volume) -> list[dict]:
    """Liệt kê các file đang dùng: chỉ số, tên, kích thước gốc, chế độ bảo vệ,
    đường dẫn gốc, thời gian. (Chức năng 3 của đề)"""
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


def import_file(volume: Volume, src_path: str, protection_mode: int = 1,
                file_password: str | None = None) -> int:
    """Đưa file ngoài vào MyFS, trả về chỉ số mục. Lưu thuộc tính và đường dẫn gốc.

    File > 100MB dùng chế độ 0. File > 1000MB thì từ chối. (Chức năng 6 của đề)
    """
    raise NotImplementedError("import_file chưa được hiện thực")


def export_file(volume: Volume, index: int, dest_dir: str | None = None,
                file_password: str | None = None, restore_original_path: bool = False) -> str:
    """Đưa file ra ngoài, kiểm tra hash, khôi phục thuộc tính. Trả về đường dẫn đã ghi."""
    raise NotImplementedError("export_file chưa được hiện thực")


def set_file_password(volume: Volume, index: int, new_password: str,
                      old_password: str | None = None) -> None:
    """Đặt hoặc đổi mật khẩu riêng cho một file (chuyển sang chế độ 2), mã hóa lại
    nội dung với salt và nonce mới và đệm ngẫu nhiên mới. (Chức năng 4 và 5 của đề)"""
    raise NotImplementedError("set_file_password chưa được hiện thực")