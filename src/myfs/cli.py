"""Giao diện dòng lệnh của MyFS.

Ví dụ:
    python -m myfs create --dri MyFS.DRI --usb MyFS.USB
    python -m myfs list   --dri MyFS.DRI --usb MyFS.USB
    python -m myfs import --dri MyFS.DRI --usb MyFS.USB --mode 2 secret.pdf
    python -m myfs export --dri MyFS.DRI --usb MyFS.USB 0 --dest ./out
    python -m myfs set-password --dri MyFS.DRI --usb MyFS.USB 0
"""
from __future__ import annotations

import argparse
from datetime import datetime
import getpass
import os
import sys

from . import __version__
from .constants import (
    DEFAULT_DRI_NAME,
    DEFAULT_USB_NAME,
    IMPORTANT_FILE_LIMIT,
    MODE_FILE_KEY,
    MODE_PLAIN,
    MODE_VOLUME_KEY,
    STATE_USED,
)
from .errors import LimitError, MyFSError
from .operations import export_file, import_file, list_files, set_file_password
from .volume import create_volume, open_volume

_MODE_LABELS = {
    MODE_PLAIN: "0 (Không mã hóa)",
    MODE_VOLUME_KEY: "1 (Khóa volume)",
    MODE_FILE_KEY: "2 (Mật khẩu riêng)",
}


def _format_size(num_bytes: int) -> str:
    """Định dạng kích thước file sang chuỗi dễ đọc (B / KB / MB)."""
    if num_bytes < 1024:
        return f"{num_bytes} B"
    if num_bytes < 1024 * 1024:
        return f"{num_bytes / 1024:.1f} KB"
    return f"{num_bytes / (1024 * 1024):.2f} MB"


def _format_ns(timestamp_ns: int) -> str:
    """Chuyển thời gian nanosecond từ Unix epoch sang YYYY-MM-DD HH:MM:SS."""
    if timestamp_ns <= 0:
        return "-"
    try:
        return datetime.fromtimestamp(timestamp_ns / 1_000_000_000).strftime("%Y-%m-%d %H:%M:%S")
    except (OSError, OverflowError, ValueError):
        return str(timestamp_ns)


def _prompt_new_password(prompt: str, confirm_prompt: str) -> str:
    """Đọc mật khẩu mới qua getpass và yêu cầu nhập lại để xác nhận."""
    pw1 = getpass.getpass(prompt)
    if not pw1:
        raise ValueError("Mật khẩu không được để trống")
    pw2 = getpass.getpass(confirm_prompt)
    if pw1 != pw2:
        raise ValueError("Hai lần nhập mật khẩu không khớp")
    return pw1


def _confirm_reuse_deleted(index: int, deleted_name: str) -> bool:
    """Hỏi xác nhận người dùng khi volume hết mục trống và cần dùng lại mục đã xóa."""
    ans = input(
        f"Volume đã hết mục trống. Dùng lại mục #{index} (đã xóa: {deleted_name})? [y/N]: "
    ).strip().lower()
    return ans in ("y", "yes")


def _ask_export_conflict(existing_path: str) -> str:
    """Hỏi người dùng khi file đích khi export đã tồn tại."""
    while True:
        ans = input(
            f"File đã tồn tại: {existing_path}\n"
            "Chọn hành động - [g]hi đè / [đ]ổi tên / [h]ủy: "
        ).strip().lower()
        if ans in ("g", "o", "overwrite"):
            return "overwrite"
        if ans in ("đ", "d", "r", "rename"):
            return "rename"
        if ans in ("h", "c", "cancel", ""):
            return "cancel"
        print("Lựa chọn không hợp lệ, vui lòng nhập g, đ hoặc h.")


def _ask_hash_mismatch(expected_hash: bytes, actual_hash: bytes) -> bool:
    """Cảnh báo khi SHA-256 của dữ liệu export không khớp content_hash."""
    print(
        "[CẢNH BÁO] SHA-256 nội dung không khớp metadata trong USB!\n"
        f"  Kỳ vọng: {expected_hash.hex()}\n"
        f"  Thực tế: {actual_hash.hex()}",
        file=sys.stderr,
    )
    ans = input("Dữ liệu có thể đã bị hỏng/sửa. Vẫn muốn xuất file? [y/N]: ").strip().lower()
    return ans in ("y", "yes")


def _build_parser() -> argparse.ArgumentParser:
    """Xây dựng bộ phân tích tham số dòng lệnh cho MyFS."""
    parser = argparse.ArgumentParser(prog="myfs", description="MyFS - hệ tập tin thu nhỏ có mã hóa")
    parser.add_argument("--version", action="version", version=f"myfs {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    def add_volume_args(p: argparse.ArgumentParser) -> None:
        p.add_argument("--dri", default=DEFAULT_DRI_NAME, help="đường dẫn file MyFS.DRI")
        p.add_argument("--usb", default=DEFAULT_USB_NAME, help="đường dẫn file USB (metadata)")

    add_volume_args(sub.add_parser("create", help="tạo volume mới và đặt mật khẩu volume"))
    add_volume_args(sub.add_parser("list", help="liệt kê các file trong MyFS"))

    p_import = sub.add_parser("import", help="đưa file từ máy vào MyFS")
    add_volume_args(p_import)
    p_import.add_argument("path", help="file cần đưa vào")
    p_import.add_argument(
        "--mode",
        type=int,
        choices=[MODE_PLAIN, MODE_VOLUME_KEY, MODE_FILE_KEY],
        default=MODE_VOLUME_KEY,
        help="chế độ bảo vệ: 0=không mã hóa, 1=khóa volume (mặc định), 2=mật khẩu riêng",
    )

    p_export = sub.add_parser("export", help="đưa file từ MyFS ra máy")
    add_volume_args(p_export)
    p_export.add_argument("index", type=int, help="chỉ số file (xem bằng lệnh list)")
    p_export.add_argument("--dest", default=None, help="thư mục đích")
    p_export.add_argument(
        "--restore-path",
        action="store_true",
        help="khôi phục về đường dẫn thư mục gốc đã lưu khi import",
    )

    p_pw = sub.add_parser("set-password", help="đặt hoặc đổi mật khẩu riêng của một file")
    add_volume_args(p_pw)
    p_pw.add_argument("index", type=int, help="chỉ số file")
    return parser


def _cmd_create(args: argparse.Namespace) -> int:
    """Thực thi lệnh create: tạo cặp file MyFS.DRI và file USB mới."""
    existing = [p for p in (args.dri, args.usb) if os.path.exists(p)]
    if existing:
        ans = input(f"File đã tồn tại ({', '.join(existing)}). Ghi đè? [y/N]: ").strip().lower()
        if ans != "y":
            print("Đã hủy tạo volume.")
            return 1

    pw = _prompt_new_password("Nhập mật khẩu volume: ", "Nhập lại mật khẩu volume: ")
    create_volume(args.dri, args.usb, pw)
    print(f"Đã tạo volume thành công:\n  DRI: {args.dri}\n  USB: {args.usb}")
    return 0


def _cmd_list(args: argparse.Namespace) -> int:
    """Thực thi lệnh list: mở volume và liệt kê các tập tin đang dùng."""
    pw = getpass.getpass("Nhập mật khẩu volume: ")
    vol = open_volume(args.dri, args.usb, pw)
    try:
        items = list_files(vol)
    finally:
        vol.close()

    if not items:
        print("Volume chưa có tập tin nào.")
        return 0

    print(
        f"{'STT':>3}  {'Tên file':<28}  {'Kích thước':>10}  {'Bảo vệ':<20}  {'Ngày sửa':<19}  Đường dẫn gốc"
    )
    print("-" * 105)
    for item in items:
        mode_str = _MODE_LABELS.get(item["protection_mode"], str(item["protection_mode"]))
        print(
            f"{item['index']:>3}  "
            f"{item['file_name'][:28]:<28}  "
            f"{_format_size(item['original_size']):>10}  "
            f"{mode_str:<20}  "
            f"{_format_ns(item['modified_time']):<19}  "
            f"{item['original_path']}"
        )
    return 0


def _cmd_import(args: argparse.Namespace) -> int:
    """Thực thi lệnh import: mở volume và đưa file ngoài vào MyFS."""
    if not os.path.isfile(args.path):
        raise FileNotFoundError(f"Không tìm thấy tập tin nguồn: {args.path}")

    vol_pw = getpass.getpass("Nhập mật khẩu volume: ")
    vol = open_volume(args.dri, args.usb, vol_pw)
    try:
        file_pw: str | None = None
        if os.path.getsize(args.path) > IMPORTANT_FILE_LIMIT:
            if args.mode != MODE_PLAIN:
                print("Lưu ý: tập tin > 100MB sẽ được tự động lưu ở chế độ 0 (không mã hóa).")
        elif args.mode == MODE_FILE_KEY:
            file_pw = _prompt_new_password(
                "Nhập mật khẩu riêng cho file: ",
                "Nhập lại mật khẩu riêng cho file: ",
            )
        idx = import_file(
            vol,
            args.path,
            protection_mode=args.mode,
            file_password=file_pw,
            confirm_reuse_deleted=_confirm_reuse_deleted,
        )
        print(f"Đã import vào mục #{idx}")
    finally:
        vol.close()
    return 0


def _cmd_export(args: argparse.Namespace) -> int:
    """Thực thi lệnh export: mở volume và xuất file từ MyFS ra ngoài."""
    vol_pw = getpass.getpass("Nhập mật khẩu volume: ")
    vol = open_volume(args.dri, args.usb, vol_pw)
    try:
        file_pw: str | None = None
        if 0 <= args.index < len(vol.full_entries):
            entry = vol.full_entries[args.index]
            if entry.state == STATE_USED and entry.protection_mode == MODE_FILE_KEY:
                file_pw = getpass.getpass("Nhập mật khẩu riêng của file: ")
        out_path = export_file(
            vol,
            args.index,
            dest_dir=args.dest,
            file_password=file_pw,
            restore_original_path=args.restore_path,
            on_conflict=_ask_export_conflict,
            confirm_hash_mismatch=_ask_hash_mismatch,
        )
        print(f"Đã export ra: {out_path}")
    finally:
        vol.close()
    return 0


def _cmd_set_password(args: argparse.Namespace) -> int:
    """Thực thi lệnh set-password: đặt hoặc đổi mật khẩu riêng cho 1 file."""
    vol_pw = getpass.getpass("Nhập mật khẩu volume: ")
    vol = open_volume(args.dri, args.usb, vol_pw)
    try:
        old_pw: str | None = None
        if 0 <= args.index < len(vol.full_entries):
            entry = vol.full_entries[args.index]
            if entry.state == STATE_USED:
                if entry.original_size > IMPORTANT_FILE_LIMIT:
                    raise LimitError(
                        "Tập tin lớn hơn 100MB thuộc chế độ không mã hóa, không hỗ trợ đặt mật khẩu"
                    )
                if entry.protection_mode == MODE_FILE_KEY:
                    old_pw = getpass.getpass("Nhập mật khẩu cũ của file: ")
        new_pw = _prompt_new_password(
            "Nhập mật khẩu mới cho file: ",
            "Nhập lại mật khẩu mới cho file: ",
        )
        set_file_password(vol, args.index, new_pw, old_password=old_pw)
        print(f"Đã cập nhật mật khẩu cho mục #{args.index}")
    finally:
        vol.close()
    return 0


def main(argv: list[str] | None = None) -> int:
    """Điểm vào chính của CLI MyFS."""
    args = _build_parser().parse_args(argv)
    try:
        handlers = {
            "create": _cmd_create,
            "list": _cmd_list,
            "import": _cmd_import,
            "export": _cmd_export,
            "set-password": _cmd_set_password,
        }
        return handlers[args.command](args)
    except NotImplementedError as exc:
        print(f"[chưa làm] {exc}", file=sys.stderr)
        return 2
    except (MyFSError, ValueError, OSError) as exc:
        print(f"Lỗi: {exc}", file=sys.stderr)
        return 1
