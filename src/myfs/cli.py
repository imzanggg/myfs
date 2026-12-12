"""Giao diện dòng lệnh (CLI) của hệ tập tin MyFS.

Ví dụ sử dụng:
    python -m myfs create --dri MyFS.DRI --usb MyFS.USB
    python -m myfs list   --dri MyFS.DRI --usb MyFS.USB
    python -m myfs list   --dri MyFS.DRI --usb MyFS.USB --deleted
    python -m myfs import --dri MyFS.DRI --usb MyFS.USB --mode 2 secret.pdf
    python -m myfs export --dri MyFS.DRI --usb MyFS.USB 0 --dest ./out
    python -m myfs set-password --dri MyFS.DRI --usb MyFS.USB 0
    python -m myfs delete  --dri MyFS.DRI --usb MyFS.USB 0                # xóa thường (phục hồi được)
    python -m myfs delete  --dri MyFS.DRI --usb MyFS.USB 0 --permanent    # xóa vĩnh viễn
    python -m myfs recover --dri MyFS.DRI --usb MyFS.USB 0                # phục hồi file đã xóa thường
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
    STATE_DELETED,
    STATE_USED,
)
from .deletion import delete_file, list_deleted_files, permanent_delete_file, recover_file
from .errors import LimitError, MyFSError
from .operations import export_file, import_file, list_files, set_file_password
from .volume import create_volume, open_volume

_MODE_LABELS = {
    MODE_PLAIN: "0 (Không mã hóa)",
    MODE_VOLUME_KEY: "1 (Khóa volume)",
    MODE_FILE_KEY: "2 (Mật khẩu riêng)",
}


def _format_size(num_bytes: int) -> str:
    """Định dạng kích thước byte thành chuỗi dễ đọc (B / KB / MB)."""
    if num_bytes < 1024:
        return f"{num_bytes} B"
    if num_bytes < 1024 * 1024:
        return f"{num_bytes / 1024:.1f} KB"
    return f"{num_bytes / (1024 * 1024):.2f} MB"


def _format_ns(timestamp_ns: int) -> str:
    """Chuyển thời gian nanosecond từ Unix epoch sang chuỗi YYYY-MM-DD HH:MM:SS."""
    if timestamp_ns <= 0:
        return "-"
    try:
        return datetime.fromtimestamp(timestamp_ns / 1_000_000_000).strftime("%Y-%m-%d %H:%M:%S")
    except (OSError, OverflowError, ValueError):
        return str(timestamp_ns)


def _prompt_new_password(prompt: str, confirm_prompt: str) -> str:
    """Đọc mật khẩu mới qua getpass (ẩn ký tự) và yêu cầu nhập lại để xác nhận."""
    pw1 = getpass.getpass(prompt)
    if not pw1:
        raise ValueError("Mật khẩu không được để trống")
    pw2 = getpass.getpass(confirm_prompt)
    if pw1 != pw2:
        raise ValueError("Hai lần nhập mật khẩu không khớp")
    return pw1


def _confirm_reuse_deleted(index: int, deleted_name: str) -> bool:
    """Hỏi người dùng có đồng ý ghi đè vào mục đã xóa khi volume hết mục trống hay không."""
    ans = input(
        f"Volume đã hết mục trống. Dùng lại mục #{index} (đã xóa: {deleted_name})? [y/N]: "
    ).strip().lower()
    return ans in ("y", "yes")


def _confirm_permanent_delete(index: int, name: str) -> bool:
    """Hỏi xác nhận trước khi xóa vĩnh viễn vì dữ liệu sẽ bị ghi đè không thể phục hồi."""
    label = f" ({name})" if name else ""
    ans = input(
        f"XÓA VĨNH VIỄN mục #{index}{label}: dữ liệu sẽ bị ghi đè và KHÔNG thể phục hồi. "
        "Tiếp tục? [y/N]: "
    ).strip().lower()
    return ans in ("y", "yes")


def _ask_export_conflict(existing_path: str) -> str:
    """Hỏi người dùng chọn ghi đè, đổi tên hay hủy khi file đích đã tồn tại."""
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
    """Cảnh báo khi SHA-256 khi export không khớp metadata và hỏi có tiếp tục xuất không."""
    print(
        "[CẢNH BÁO] SHA-256 nội dung không khớp metadata trong USB!\n"
        f"  Kỳ vọng: {expected_hash.hex()}\n"
        f"  Thực tế: {actual_hash.hex()}",
        file=sys.stderr,
    )
    ans = input("Dữ liệu có thể đã bị hỏng/sửa. Vẫn muốn xuất file? [y/N]: ").strip().lower()
    return ans in ("y", "yes")


def _build_parser() -> argparse.ArgumentParser:
    """Khởi tạo cây phân tích tham số dòng lệnh và các lệnh con của MyFS."""
    parser = argparse.ArgumentParser(prog="myfs", description="MyFS - hệ tập tin thu nhỏ có mã hóa")
    parser.add_argument("--version", action="version", version=f"myfs {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    def add_volume_args(p: argparse.ArgumentParser) -> None:
        """Gắn cặp tham số --dri và --usb dùng chung cho mọi lệnh con."""
        p.add_argument("--dri", default=DEFAULT_DRI_NAME, help="đường dẫn file MyFS.DRI")
        p.add_argument("--usb", default=DEFAULT_USB_NAME, help="đường dẫn file USB (metadata)")

    add_volume_args(sub.add_parser("create", help="tạo volume mới và đặt mật khẩu volume"))

    p_list = sub.add_parser("list", help="liệt kê các file trong MyFS")
    add_volume_args(p_list)
    p_list.add_argument(
        "--deleted",
        action="store_true",
        help="liệt kê các file đã xóa thường (còn phục hồi được) thay vì file đang dùng",
    )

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

    p_del = sub.add_parser(
        "delete",
        help="xóa một file (mặc định: xóa thường, phục hồi được; --permanent: xóa vĩnh viễn)",
    )
    add_volume_args(p_del)
    p_del.add_argument("index", type=int, help="chỉ số file (xem bằng lệnh list)")
    p_del.add_argument(
        "--permanent",
        action="store_true",
        help="xóa vĩnh viễn: ghi đè dữ liệu, không thể phục hồi",
    )
    p_del.add_argument(
        "--yes",
        action="store_true",
        help="không hỏi xác nhận khi xóa vĩnh viễn",
    )

    p_rec = sub.add_parser("recover", help="phục hồi một file đã xóa thường")
    add_volume_args(p_rec)
    p_rec.add_argument("index", type=int, help="chỉ số file (xem bằng lệnh list --deleted)")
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


def _print_file_table(items: list[dict]) -> None:
    """In bảng thông tin tập tin định dạng cột (dùng chung cho list và list --deleted)."""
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


def _cmd_list(args: argparse.Namespace) -> int:
    """Thực thi lệnh list: mở volume và liệt kê các tập tin đang dùng hoặc đã xóa (--deleted)."""
    pw = getpass.getpass("Nhập mật khẩu volume: ")
    vol = open_volume(args.dri, args.usb, pw)
    try:
        items = list_deleted_files(vol) if args.deleted else list_files(vol)
    finally:
        vol.close()

    if not items:
        print("Không có tập tin nào đã xóa." if args.deleted else "Volume chưa có tập tin nào.")
        return 0

    if args.deleted:
        print("Các tập tin đã xóa thường (dùng 'recover <STT>' để phục hồi):")
    _print_file_table(items)
    return 0


def _cmd_import(args: argparse.Namespace) -> int:
    """Thực thi lệnh import: mở volume và đưa tập tin từ máy vào MyFS."""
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
    """Thực thi lệnh export: mở volume và xuất tập tin từ MyFS ra ngoài."""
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
    """Thực thi lệnh set-password: đặt mới hoặc thay đổi mật khẩu riêng của 1 tập tin."""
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


def _cmd_delete(args: argparse.Namespace) -> int:
    """Thực thi lệnh delete: xóa thường (mặc định) hoặc xóa vĩnh viễn (--permanent)."""
    vol_pw = getpass.getpass("Nhập mật khẩu volume: ")
    vol = open_volume(args.dri, args.usb, vol_pw)
    try:
        if not args.permanent:
            delete_file(vol, args.index)
            print(
                f"Đã xóa mục #{args.index}. Có thể phục hồi bằng: "
                f"recover {args.index} (xem danh sách bằng: list --deleted)"
            )
            return 0

        name = ""
        if 0 <= args.index < len(vol.full_entries):
            name = vol.full_entries[args.index].file_name
        if not args.yes and not _confirm_permanent_delete(args.index, name):
            print("Đã hủy xóa vĩnh viễn.")
            return 1
        wiped = permanent_delete_file(vol, args.index)
        print(f"Đã xóa vĩnh viễn mục #{args.index}.")
        if not wiped:
            print(
                "[CẢNH BÁO] Khối dữ liệu chồng lên khối của file khác nên không ghi đè được; "
                "thông tin giải mã đã bị xóa.",
                file=sys.stderr,
            )
    finally:
        vol.close()
    return 0


def _cmd_recover(args: argparse.Namespace) -> int:
    """Thực thi lệnh recover: phục hồi một tập tin đã xóa thường nếu dữ liệu còn nguyên vẹn."""
    vol_pw = getpass.getpass("Nhập mật khẩu volume: ")
    vol = open_volume(args.dri, args.usb, vol_pw)
    try:
        file_pw: str | None = None
        if 0 <= args.index < len(vol.full_entries):
            entry = vol.full_entries[args.index]
            if entry.state == STATE_DELETED and entry.protection_mode == MODE_FILE_KEY:
                file_pw = getpass.getpass("Nhập mật khẩu riêng của file: ")
        recover_file(vol, args.index, file_password=file_pw)
        print(f"Đã phục hồi mục #{args.index}")
    finally:
        vol.close()
    return 0


def main(argv: list[str] | None = None) -> int:
    """Điểm vào chính của CLI MyFS: phân tích tham số, điều phối handler và xử lý lỗi."""
    args = _build_parser().parse_args(argv)
    try:
        handlers = {
            "create": _cmd_create,
            "list": _cmd_list,
            "import": _cmd_import,
            "export": _cmd_export,
            "set-password": _cmd_set_password,
            "delete": _cmd_delete,
            "recover": _cmd_recover,
        }
        return handlers[args.command](args)
    except NotImplementedError as exc:
        print(f"[chưa làm] {exc}", file=sys.stderr)
        return 2
    except (MyFSError, ValueError, OSError) as exc:
        print(f"Lỗi: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
