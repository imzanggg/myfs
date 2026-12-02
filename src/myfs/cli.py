"""Giao diện dòng lệnh của MyFS (khung ban đầu).

Ví dụ:
    python -m myfs create --dri MyFS.DRI --usb MyFS.USB
    python -m myfs list   --dri MyFS.DRI --usb MyFS.USB
"""
from __future__ import annotations

import argparse
import getpass
import sys

from . import __version__
from .constants import DEFAULT_DRI_NAME, DEFAULT_USB_NAME
from .errors import MyFSError


def _build_parser() -> argparse.ArgumentParser:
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

    p_export = sub.add_parser("export", help="đưa file từ MyFS ra máy")
    add_volume_args(p_export)
    p_export.add_argument("index", type=int, help="chỉ số file (xem bằng lệnh list)")
    p_export.add_argument("--dest", default=None, help="thư mục đích")

    p_pw = sub.add_parser("set-password", help="đặt hoặc đổi mật khẩu riêng của một file")
    add_volume_args(p_pw)
    p_pw.add_argument("index", type=int, help="chỉ số file")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        # TODO: nối với volume.create_volume / open_volume và operations.*
        # Mật khẩu luôn đọc bằng getpass, không nhận qua tham số dòng lệnh.
        _ = getpass  # tránh cảnh báo import chưa dùng cho đến khi hiện thực
        raise NotImplementedError(f"Lệnh '{args.command}' chưa được hiện thực")
    except NotImplementedError as exc:
        print(f"[chưa làm] {exc}", file=sys.stderr)
        return 2
    except MyFSError as exc:
        print(f"Lỗi: {exc}", file=sys.stderr)
        return 1
