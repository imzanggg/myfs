"""Các lỗi riêng của MyFS, để giao diện (CLI) báo lỗi đúng loại."""


class MyFSError(Exception):
    """Lỗi gốc của mọi lỗi trong MyFS."""


class FormatError(MyFSError):
    """File không đúng định dạng MyFS (sai magic, sai version, sai kích thước...)."""


class WrongPasswordError(MyFSError):
    """Mật khẩu sai (giá trị kiểm tra không khớp)."""


class IntegrityError(MyFSError):
    """Dữ liệu bị hỏng hoặc bị sửa (thẻ GCM hoặc hash không khớp)."""


class LimitError(MyFSError):
    """Vượt giới hạn thiết kế (127 file, 1000MB, độ dài tên/đường dẫn...)."""
