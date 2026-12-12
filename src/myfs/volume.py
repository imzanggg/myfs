"""Tạo và mở volume MyFS (tài liệu thiết kế, mục 6.1 và 6.2).

Thứ tự ghi an toàn khi mất điện:
  dữ liệu file -> bảng công khai DRI (+ bản sao) -> file USB ghi CUỐI CÙNG (bản chuẩn).
Nhờ vậy, nếu gặp sự cố giữa chừng thì lần mở volume tiếp theo, quy tắc
"USB thắng" sẽ tự động đối chiếu và sửa lại phần bảng/header của DRI cho khớp.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import os
import platform
import tempfile
import uuid

from .constants import (
    BACKUP_HEADER_OFFSET,
    BACKUP_TABLE_OFFSET,
    DATA_REGION_OFFSET,
    HEADER_SIZE,
    MAGIC_USB,
    MAX_FILES,
    PUBLIC_TABLE_OFFSET,
    PUBLIC_TABLE_SIZE,
    SALT_SIZE,
    USB_IV_SIZE,
    USB_MAGIC_SIZE,
    USB_TOTAL_SIZE,
)
from .crypto_layer import (
    DEFAULT_PBKDF2,
    KdfParams,
    check_equal,
    decrypt,
    derive_keys,
    encrypt,
    random_bytes,
    sha256,
)
from .errors import FormatError, IntegrityError, MyFSError, WrongPasswordError
from .structs import (
    FullEntry,
    Header,
    PublicEntry,
    UsbInner,
    pack_public_table,
    pack_usb_plain,
    unpack_usb_plain,
)


def _read_machine_guid_windows() -> str | None:
    """Đọc MachineGuid từ Windows Registry; trả về None nếu không truy cập được."""
    try:
        import winreg  # Chỉ khả dụng trên hệ điều hành Windows

        key_path = r"SOFTWARE\Microsoft\Cryptography"
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key_path) as key:
            val, _ = winreg.QueryValueEx(key, "MachineGuid")
            if isinstance(val, str) and val.strip():
                return val.strip()
    except OSError:
        return None
    return None


def _read_machine_id_linux() -> str | None:
    """Đọc machine-id trên Linux từ /etc/machine-id hoặc /var/lib/dbus/machine-id."""
    for path in ("/etc/machine-id", "/var/lib/dbus/machine-id"):
        try:
            with open(path, "r", encoding="utf-8") as f:
                val = f.read().strip()
                if val:
                    return val
        except OSError:
            continue
    return None


def get_machine_id_hash() -> bytes:
    """Tính mã nhận diện máy 32 byte (SHA-256) phục vụ ràng buộc máy tạo volume (chức năng B/9).

    Ưu tiên định danh chuẩn của hệ điều hành (MachineGuid trên Windows, machine-id trên Linux).
    Nếu chạy trong môi trường hạn chế (ví dụ container tối giản), dùng dự phòng
    từ tên hệ điều hành, tên host và địa chỉ MAC (uuid.getnode).
    """
    system = platform.system()
    raw_id: str | None = None
    if system == "Windows":
        raw_id = _read_machine_guid_windows()
    elif system == "Linux":
        raw_id = _read_machine_id_linux()

    if not raw_id:
        raw_id = f"{system}:{platform.node()}:{uuid.getnode()}"

    return sha256(b"MyFS-machine:" + raw_id.encode("utf-8"))


def _atomic_write(path: str, data: bytes) -> None:
    """Ghi đè file an toàn: ghi ra file tạm cùng thư mục, fsync rồi os.replace."""
    abs_path = os.path.abspath(path)
    parent = os.path.dirname(abs_path) or "."
    fd, tmp_path = tempfile.mkstemp(prefix=".myfs_", suffix=".tmp", dir=parent)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, abs_path)
    except BaseException:
        if os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except OSError:
                pass
        raise


@dataclass
class Volume:
    """Đại diện cho một volume MyFS đang mở và trạng thái đồng bộ trong bộ nhớ."""

    dri_path: str
    usb_path: str
    header: Header
    public_entries: list[PublicEntry]
    full_entries: list[FullEntry]
    # GIẢN LƯỢC: kiểu bytes trong Python là bất biến nên không thể ghi đè 0 trực tiếp
    # lên vùng nhớ cũ như bytearray trong C; chỉ xóa tham chiếu khi đóng volume.
    volume_key: bytes = field(default=b"", repr=False)
    machine_id_hash: bytes = field(default_factory=lambda: bytes(32), repr=False)

    def sync_dri_tables(self) -> None:
        """Ghi bảng công khai hiện tại xuống cả vùng chính và vùng bản sao trong file DRI."""
        table_bytes = pack_public_table(self.public_entries)
        with open(self.dri_path, "r+b") as f:
            f.seek(PUBLIC_TABLE_OFFSET)
            f.write(table_bytes)
            f.seek(BACKUP_TABLE_OFFSET)
            f.write(table_bytes)
            f.flush()
            os.fsync(f.fileno())

    def save_usb(self) -> None:
        """Mã hóa lại toàn bộ metadata nhạy cảm bằng khóa volume với nonce mới rồi ghi USB."""
        if not self.volume_key:
            raise MyFSError("Volume chưa có khóa mở để lưu USB")
        header_hash = sha256(self.header.pack())
        inner = UsbInner(
            volume_id=self.header.volume_id,
            machine_id_hash=self.machine_id_hash,
            header_hash=header_hash,
        )
        usb_plain = pack_usb_plain(inner, self.full_entries)
        iv16, blob = encrypt(self.volume_key, usb_plain)
        usb_bytes = MAGIC_USB + iv16 + blob
        if len(usb_bytes) != USB_TOTAL_SIZE:
            raise FormatError(
                f"Kích thước file USB không khớp thiết kế: {len(usb_bytes)} != {USB_TOTAL_SIZE}"
            )
        _atomic_write(self.usb_path, usb_bytes)

    def close(self) -> None:
        """Xóa tham chiếu khóa volume khỏi bộ nhớ khi kết thúc phiên làm việc."""
        self.volume_key = b""


def create_volume(
    dri_path: str,
    usb_path: str,
    volume_password: str,
    kdf: KdfParams = DEFAULT_PBKDF2,
    machine_id_hash: bytes | None = None,
) -> None:
    """Tạo cặp file MyFS.DRI và MyFS.USB rỗng mới (chức năng 1 và 2 của đề).

    Quy trình:
      1. Sinh ngẫu nhiên volume_id (16 byte) và volume_salt (16 byte).
      2. Dẫn xuất khóa volume và giá trị kiểm tra mật khẩu (password_check).
      3. Tính mã nhận diện máy tạo volume.
      4. Đóng gói Header + 127 PublicEntry trống (kèm bản sao) rồi ghi DRI.
      5. Tính header_hash, đóng gói 127 FullEntry trống, mã hóa với nonce mới và ghi USB.
    """
    if not volume_password:
        raise ValueError("Mật khẩu volume không được để trống")

    # 1. Sinh thông số ngẫu nhiên cho volume mới
    volume_id = random_bytes(16)
    volume_salt = random_bytes(SALT_SIZE)

    # 2. Sinh khóa volume và giá trị kiểm tra mật khẩu (không bao giờ lưu mật khẩu/khóa)
    volume_key, password_check = derive_keys(volume_password, volume_salt, kdf)

    # 3. Tính mã nhận diện máy tạo volume
    machine_hash = machine_id_hash if machine_id_hash is not None else get_machine_id_hash()
    if len(machine_hash) != 32:
        raise FormatError("machine_id_hash phải dài đúng 32 byte")

    # 4. Tạo header + 127 mục công khai trống rồi ghi DRI (kèm bản sao)
    header = Header(
        volume_id=volume_id,
        volume_salt=volume_salt,
        password_check=password_check,
        kdf_id=kdf.kdf_id,
        kdf_param1=kdf.param1,
        kdf_param2=kdf.param2,
        kdf_param3=kdf.param3,
    )
    header_bytes = header.pack()
    public_entries = [PublicEntry() for _ in range(MAX_FILES)]
    public_table_bytes = pack_public_table(public_entries)

    # Bố cục DRI rỗng: Header (512) + Bảng (4096) + Bản sao Header (512) + Bản sao Bảng (4096)
    dri_initial = header_bytes + public_table_bytes + header_bytes + public_table_bytes
    assert len(dri_initial) == DATA_REGION_OFFSET
    _atomic_write(dri_path, dri_initial)

    # 5. Tính hash header, gom vùng nhạy cảm USB (127 mục đầy đủ trống) rồi mã hóa bằng nonce mới
    header_hash = sha256(header_bytes)
    inner = UsbInner(
        volume_id=volume_id,
        machine_id_hash=machine_hash,
        header_hash=header_hash,
    )
    full_entries = [FullEntry() for _ in range(MAX_FILES)]
    usb_plain = pack_usb_plain(inner, full_entries)
    iv16, blob = encrypt(volume_key, usb_plain)
    usb_bytes = MAGIC_USB + iv16 + blob
    if len(usb_bytes) != USB_TOTAL_SIZE:
        raise FormatError(
            f"Kích thước file USB không khớp thiết kế: {len(usb_bytes)} != {USB_TOTAL_SIZE}"
        )
    _atomic_write(usb_path, usb_bytes)


def _try_unpack_header(raw: bytes) -> tuple[Header | None, FormatError | None]:
    """Thử giải mã header 512 byte; trả về (Header, None) hoặc (None, FormatError)."""
    try:
        return Header.unpack(raw), None
    except FormatError as exc:
        return None, exc


def _derive_and_check_password(header: Header, volume_password: str) -> bytes | None:
    """Dẫn xuất khóa từ mật khẩu theo tham số trong header và đối chiếu password_check."""
    params = KdfParams(
        kdf_id=header.kdf_id,
        param1=header.kdf_param1,
        param2=header.kdf_param2,
        param3=header.kdf_param3,
    )
    vol_key, pw_check = derive_keys(volume_password, header.volume_salt, params)
    if check_equal(pw_check, header.password_check):
        return vol_key
    return None


def open_volume(
    dri_path: str,
    usb_path: str,
    volume_password: str,
    verify_machine: bool = False,
    machine_id_hash: bytes | None = None,
) -> Volume:
    """Mở volume: kiểm tra định dạng, xác thực mật khẩu, giải mã USB và đối chiếu DRI-USB.

    Hành vi xử lý lỗi và tự phục hồi:
      - Sai mật khẩu -> WrongPasswordError.
      - Thẻ GCM hoặc hash/volume_id sai -> IntegrityError.
      - Khác máy tạo (khi verify_machine=True) -> MyFSError.
      - Nếu header chính bị hỏng nhưng bản sao khớp header_hash trong USB -> tự phục hồi header chính.
      - Nếu bảng công khai DRI lệch so với USB -> bản USB thắng và tự sửa lại bảng DRI.
    """
    if not os.path.isfile(dri_path):
        raise MyFSError(f"Không tìm thấy file DRI: {dri_path}")
    if not os.path.isfile(usb_path):
        raise MyFSError(f"Không tìm thấy file USB: {usb_path}")

    # 1. Đọc vùng đầu DRI (header chính + bảng chính + bản sao của cả hai)
    with open(dri_path, "rb") as f:
        dri_head_region = f.read(DATA_REGION_OFFSET)
    if len(dri_head_region) < DATA_REGION_OFFSET:
        raise FormatError(
            f"File DRI quá nhỏ ({len(dri_head_region)} byte), tối thiểu {DATA_REGION_OFFSET} byte"
        )

    raw_primary_hdr = dri_head_region[0:HEADER_SIZE]
    raw_primary_tbl = dri_head_region[PUBLIC_TABLE_OFFSET : PUBLIC_TABLE_OFFSET + PUBLIC_TABLE_SIZE]
    raw_backup_hdr = dri_head_region[BACKUP_HEADER_OFFSET : BACKUP_HEADER_OFFSET + HEADER_SIZE]
    raw_backup_tbl = dri_head_region[BACKUP_TABLE_OFFSET : BACKUP_TABLE_OFFSET + PUBLIC_TABLE_SIZE]

    primary_hdr, primary_err = _try_unpack_header(raw_primary_hdr)
    backup_hdr, _ = _try_unpack_header(raw_backup_hdr)
    if primary_hdr is None and backup_hdr is None:
        assert primary_err is not None
        raise primary_err

    # 2. Đọc và kiểm tra định dạng ngoài của file USB
    with open(usb_path, "rb") as f:
        usb_bytes = f.read()
    if len(usb_bytes) != USB_TOTAL_SIZE:
        raise FormatError(
            f"Kích thước file USB không hợp lệ: {len(usb_bytes)} byte (cần {USB_TOTAL_SIZE})"
        )
    if usb_bytes[:USB_MAGIC_SIZE] != MAGIC_USB:
        raise FormatError("Sai magic: đây không phải file USB của MyFS")

    iv16 = usb_bytes[USB_MAGIC_SIZE : USB_MAGIC_SIZE + USB_IV_SIZE]
    usb_blob = usb_bytes[USB_MAGIC_SIZE + USB_IV_SIZE :]

    # 3. Kiểm tra mật khẩu volume (ưu tiên header chính; nếu hỏng thì thử bản sao)
    vol_key: bytes | None = None
    if primary_hdr is not None:
        vol_key = _derive_and_check_password(primary_hdr, volume_password)
    if vol_key is None and backup_hdr is not None:
        # Chỉ tính KDF lại nếu bản sao khác bản chính để tránh tốn thời gian thừa
        if primary_hdr is None or raw_backup_hdr != raw_primary_hdr:
            vol_key = _derive_and_check_password(backup_hdr, volume_password)

    if vol_key is None:
        raise WrongPasswordError("Sai mật khẩu volume")

    # 4. Giải mã vùng nhạy cảm của USB (sai thẻ GCM -> IntegrityError)
    usb_plain = decrypt(vol_key, iv16, usb_blob)
    inner, full_entries = unpack_usb_plain(usb_plain)

    # 5. Kiểm tra chéo header_hash và volume_id; khôi phục header nếu 1 trong 2 bản bị hỏng
    need_repair_primary_hdr = False
    need_repair_backup_hdr = False

    if primary_hdr is not None and check_equal(sha256(raw_primary_hdr), inner.header_hash):
        active_hdr = primary_hdr
        if raw_backup_hdr != raw_primary_hdr:
            need_repair_backup_hdr = True
    elif backup_hdr is not None and check_equal(sha256(raw_backup_hdr), inner.header_hash):
        active_hdr = backup_hdr
        need_repair_primary_hdr = True
    else:
        # Phân biệt lỗi nhầm cặp DRI-USB với lỗi cả 2 bản header bị sửa
        candidate = primary_hdr or backup_hdr
        assert candidate is not None
        if not check_equal(candidate.volume_id, inner.volume_id):
            raise IntegrityError("Volume ID giữa DRI và USB không khớp (nhầm cặp file)")
        raise IntegrityError("Header DRI và bản sao đều không khớp header_hash trong USB")

    if not check_equal(active_hdr.volume_id, inner.volume_id):
        raise IntegrityError("Volume ID giữa DRI và USB không khớp")

    # 6. Kiểm tra mã nhận diện máy (chức năng B/9)
    if verify_machine:
        current_machine = machine_id_hash if machine_id_hash is not None else get_machine_id_hash()
        if not check_equal(inner.machine_id_hash, current_machine):
            raise MyFSError("Volume này được tạo trên máy khác, không thể mở trên máy hiện tại")

    # 7. Kiểm tra chéo 127 mục công khai (DRI + bản sao) với 127 mục đầy đủ trong USB
    expected_public = [
        PublicEntry(state=e.state, data_offset=e.data_offset, stored_size=e.stored_size)
        for e in full_entries
    ]
    expected_public_bytes = pack_public_table(expected_public)
    need_repair_tables = (
        raw_primary_tbl != expected_public_bytes
        or raw_backup_tbl != expected_public_bytes
    )

    # Nếu phát hiện lệch: bản USB thắng, sửa lại các vùng hỏng trong DRI
    if need_repair_primary_hdr or need_repair_backup_hdr or need_repair_tables:
        canonical_hdr_bytes = active_hdr.pack()
        with open(dri_path, "r+b") as f:
            if need_repair_primary_hdr:
                f.seek(0)
                f.write(canonical_hdr_bytes)
            if need_repair_backup_hdr:
                f.seek(BACKUP_HEADER_OFFSET)
                f.write(canonical_hdr_bytes)
            if need_repair_tables:
                f.seek(PUBLIC_TABLE_OFFSET)
                f.write(expected_public_bytes)
                f.seek(BACKUP_TABLE_OFFSET)
                f.write(expected_public_bytes)
            f.flush()
            os.fsync(f.fileno())

    return Volume(
        dri_path=dri_path,
        usb_path=usb_path,
        header=active_hdr,
        public_entries=expected_public,
        full_entries=full_entries,
        volume_key=vol_key,
        machine_id_hash=inner.machine_id_hash,
    )
