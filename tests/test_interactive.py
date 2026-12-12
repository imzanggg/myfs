"""Bộ kiểm thử hợp nhất duy nhất cho MyFS (6 tầng + chạy theo tham số + chế độ tương tác).

Cấu trúc 6 tầng kiểm thử trong file này:
    - crypto   (TestCrypto)     : Tầng 1 - Mật mã (KDF, AES-GCM, Padding, SHA-256)        [9 test]
    - structs  (TestStructs)    : Tầng 2 - Cấu trúc nhị phân (DRI & USB)                   [9 test]
    - volume   (TestVolume)     : Tầng 3 - Tạo/mở volume & tự phục hồi                    [10 test]
    - ops      (TestOperations) : Tầng 4 - Import, Export, Đặt/đổi mật khẩu file          [7 test]
    - deletion (TestDeletion)   : Tầng 5 - Xóa thường, xóa vĩnh viễn & phục hồi           [23 test]
    - cli      (TestCliAndList) : Tầng 6 - Thao tác list_files & Giao diện CLI            [11 test]

Ví dụ sử dụng:
    python tests/test_interactive.py -help                      # xem hướng dẫn & menu tham số
    python tests/test_interactive.py                            # chạy tất cả 6 tầng + bảng tổng hợp
    python tests/test_interactive.py --suite all -q             # chạy tất cả (gọn) + bảng tổng hợp
    python tests/test_interactive.py --suite deletion           # chỉ chạy tầng xóa & phục hồi
    python tests/test_interactive.py --suite ops deletion cli   # chạy nhiều tầng được chọn
    python tests/test_interactive.py --suite all -k tamper      # lọc các test có từ khóa 'tamper'
    python tests/test_interactive.py --list-tests               # liệt kê toàn bộ test từng tầng
    python tests/test_interactive.py --interactive              # mở menu tương tác
    python -m pytest                                            # chạy toàn bộ 69 test qua pytest chuẩn
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
import getpass
import os
import struct
import sys
import time

import pytest

_THIS_FILE = os.path.abspath(__file__)
_TESTS_DIR = os.path.dirname(_THIS_FILE)
_SRC_DIR = os.path.abspath(os.path.join(_TESTS_DIR, "..", "src"))
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

from myfs import cli, deletion, operations
from myfs import constants as C
from myfs.crypto_layer import (
    DEFAULT_ARGON2ID,
    DEFAULT_PBKDF2,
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
from myfs.deletion import (
    delete_file,
    list_deleted_files,
    permanent_delete_file,
    recover_file,
)
from myfs.errors import FormatError, IntegrityError, LimitError, MyFSError, WrongPasswordError
from myfs.operations import export_file, import_file, list_files, set_file_password
from myfs.structs import (
    FullEntry,
    Header,
    PublicEntry,
    UsbInner,
    align_up,
    pack_public_table,
    pack_usb_plain,
    unpack_public_table,
    unpack_usb_plain,
)
from myfs.volume import create_volume, open_volume

# Số vòng lặp nhỏ để test KDF chạy nhanh; vận hành thật dùng DEFAULT_PBKDF2.
FAST = KdfParams(C.KDF_PBKDF2, 1000)
VOL_PW = "vol_pw"


@pytest.fixture
def paths(tmp_path):
    """Fixture tạo sẵn cặp volume rỗng (MyFS.DRI, MyFS.USB) trong thư mục tạm."""
    dri = str(tmp_path / "MyFS.DRI")
    usb = str(tmp_path / "MyFS.USB")
    create_volume(dri, usb, VOL_PW, kdf=FAST)
    return dri, usb


def _src(tmp_path, name: str, data: bytes) -> str:
    """Tạo file nguồn tạm với nội dung data để phục vụ test import."""
    p = tmp_path / name
    p.write_bytes(data)
    return str(p)


def _block(dri: str, entry) -> bytes:
    """Đọc đúng stored_size byte của một khối dữ liệu trực tiếp từ file DRI."""
    with open(dri, "rb") as f:
        f.seek(C.DATA_REGION_OFFSET + entry.data_offset)
        return f.read(entry.stored_size)


def _corrupt_block(dri: str, entry) -> None:
    """Ghi đè khối dữ liệu của mục bằng byte 0xEE để giả lập dữ liệu bị hỏng/đè mất."""
    with open(dri, "r+b") as f:
        f.seek(C.DATA_REGION_OFFSET + entry.data_offset)
        f.write(b"\xEE" * entry.stored_size)


# ===========================================================================
# TẦNG 1: MẬT MÃ (crypto_layer)
# ===========================================================================
class TestCrypto:
    """Kiểm thử tầng mật mã thuần túy: KDF, chuẩn hóa NFC, AES-GCM, padding và SHA-256."""

    def test_derive_keys_deterministic_and_salt_dependent(self):
        """Kiểm tra derive_keys ổn định với cùng salt và thay đổi khi khác salt."""
        salt = random_bytes(16)
        k1, c1 = derive_keys("mật khẩu", salt, FAST)
        k2, c2 = derive_keys("mật khẩu", salt, FAST)
        assert (k1, c1) == (k2, c2)
        k3, c3 = derive_keys("mật khẩu", random_bytes(16), FAST)
        assert k1 != k3 and c1 != c3
        assert k1 != c1 and len(k1) == len(c1) == 32

    def test_wrong_password_changes_check(self):
        """Kiểm tra giá trị verify khác nhau khi sai mật khẩu và khớp qua check_equal."""
        salt = random_bytes(16)
        _, good = derive_keys("đúng", salt, FAST)
        _, bad = derive_keys("sai", salt, FAST)
        assert check_equal(good, good)
        assert not check_equal(good, bad)

    def test_password_normalization_nfc(self):
        """Kiểm tra chuẩn hóa Unicode NFC cho mật khẩu tiếng Việt (dựng sẵn vs tổ hợp)."""
        salt = random_bytes(16)
        composed = "\u00e9"      # é dạng dựng sẵn
        decomposed = "e\u0301"   # e + dấu sắc
        assert derive_keys(composed, salt, FAST) == derive_keys(decomposed, salt, FAST)

    def test_encrypt_decrypt_roundtrip(self):
        """Kiểm tra mã hóa/giải mã AES-256-GCM và cấu trúc iv16 (12 nonce + 4 byte 0)."""
        key = random_bytes(32)
        iv, blob = encrypt(key, b"noi dung bi mat")
        assert len(iv) == 16 and iv[12:] == bytes(4)
        assert decrypt(key, iv, blob) == b"noi dung bi mat"

    def test_same_input_gives_different_ciphertext(self):
        """Kiểm tra cùng plaintext và cùng khóa vẫn sinh nonce và ciphertext khác nhau."""
        key = random_bytes(32)
        iv1, b1 = encrypt(key, b"abc")
        iv2, b2 = encrypt(key, b"abc")
        assert iv1 != iv2 and b1 != b2

    def test_tamper_and_wrong_key_detected(self):
        """Kiểm tra thẻ GCM phát hiện sửa đổi ciphertext hoặc dùng sai khóa."""
        key = random_bytes(32)
        iv, blob = encrypt(key, b"du lieu")
        tampered = bytearray(blob)
        tampered[0] ^= 1
        with pytest.raises(IntegrityError):
            decrypt(key, iv, bytes(tampered))
        with pytest.raises(IntegrityError):
            decrypt(random_bytes(32), iv, blob)

    def test_padding_varies_and_strips(self):
        """Kiểm tra đệm ngẫu nhiên thay đổi độ dài và cắt lại đúng original_size."""
        data = b"x" * 100
        lengths = {len(add_random_padding(data)) for _ in range(30)}
        assert len(lengths) > 1
        padded = add_random_padding(data)
        assert strip_padding(padded, 100) == data
        with pytest.raises(IntegrityError):
            strip_padding(b"abc", 10)

    def test_sha256_known_value(self):
        """Đối chiếu hàm sha256 với vector chuẩn của chuỗi rỗng."""
        assert sha256(b"").hex() == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

    def test_argon2id_if_available(self):
        """Kiểm tra KDF Argon2id hoạt động nhất quán khi thư viện argon2-cffi được cài đặt."""
        pytest.importorskip("argon2")
        params = KdfParams(C.KDF_ARGON2ID, 1, 1024, 1)
        salt = random_bytes(16)
        assert derive_keys("pw", salt, params) == derive_keys("pw", salt, params)


# ===========================================================================
# TẦNG 2: CẤU TRÚC NHỊ PHÂN (structs)
# ===========================================================================
class TestStructs:
    """Kiểm thử đóng gói/giải mã cấu trúc nhị phân Header, PublicEntry, FullEntry và USB."""

    def test_struct_sizes(self):
        """Đảm bảo kích thước từng struct khớp tuyệt đối với tài liệu thiết kế."""
        assert struct.calcsize(C.HEADER_FMT) == 512
        assert struct.calcsize(C.PUBLIC_ENTRY_FMT) == 32
        assert struct.calcsize(C.FULL_ENTRY_FMT) == 1024
        assert struct.calcsize(C.USB_INNER_HEADER_FMT) == 80

    def test_layout_numbers(self):
        """Kiểm tra các hằng số kích thước vùng USB và offset vùng dữ liệu DRI."""
        assert C.USB_PLAIN_SIZE == 130128
        assert C.USB_TOTAL_SIZE == 130164
        assert C.DATA_REGION_OFFSET == 512 + 4096 + 512 + 4096

    def test_header_roundtrip(self):
        """Kiểm tra pack/unpack Header 512 byte bảo toàn mọi trường dữ liệu."""
        h = Header(
            volume_id=bytes(range(16)),
            volume_salt=bytes(range(16, 32)),
            password_check=bytes(range(32)),
            kdf_id=1,
            kdf_param1=600_000,
        )
        raw = h.pack()
        assert len(raw) == 512
        assert raw[:4] == b"MYFS"
        assert Header.unpack(raw) == h

    def test_header_bad_magic(self):
        """Kiểm tra Header.unpack từ chối dữ liệu sai magic."""
        raw = bytearray(Header(bytes(16), bytes(16), bytes(32)).pack())
        raw[:4] = b"XXXX"
        with pytest.raises(FormatError):
            Header.unpack(bytes(raw))

    def test_public_table_roundtrip(self):
        """Kiểm tra pack/unpack bảng 127 PublicEntry đủ 4096 byte."""
        entries = [PublicEntry() for _ in range(C.MAX_FILES)]
        entries[3] = PublicEntry(C.STATE_USED, 1024, 777)
        raw = pack_public_table(entries)
        assert len(raw) == C.PUBLIC_TABLE_SIZE
        assert unpack_public_table(raw) == entries

    def test_full_entry_roundtrip_vietnamese(self):
        """Kiểm tra FullEntry 1024 byte hỗ trợ tên/đường dẫn UTF-8 tiếng Việt và timestamp âm."""
        e = FullEntry(
            state=C.STATE_USED,
            protection_mode=2,
            attributes=32,
            data_offset=512,
            stored_size=1234,
            original_size=1000,
            created_time=1_700_000_000_000_000_000,
            modified_time=-5,
            accessed_time=0,
            file_salt=bytes(range(16)),
            file_iv=bytes(range(16)),
            file_password_check=bytes(32),
            content_hash=bytes(range(32)),
            file_name="báo cáo đồ án.docx",
            original_path="D:\\Học tập\\An toàn thông tin\\",
        )
        raw = e.pack()
        assert len(raw) == 1024
        assert FullEntry.unpack(raw) == e

    def test_full_entry_name_too_long(self):
        """Kiểm tra FullEntry.pack ném LimitError khi tên > 255 byte hoặc path > 511 byte."""
        with pytest.raises(LimitError):
            FullEntry(file_name="a" * 256).pack()
        with pytest.raises(LimitError):
            FullEntry(original_path="a" * 512).pack()

    def test_usb_plain_roundtrip(self):
        """Kiểm tra pack_usb_plain và unpack_usb_plain bảo toàn UsbInner và 127 FullEntry."""
        inner = UsbInner(volume_id=bytes(range(16)))
        entries = [FullEntry() for _ in range(C.MAX_FILES)]
        entries[0] = FullEntry(state=C.STATE_USED, file_name="a.txt")
        raw = pack_usb_plain(inner, entries)
        assert len(raw) == C.USB_PLAIN_SIZE
        inner2, entries2 = unpack_usb_plain(raw)
        assert inner2 == inner and entries2 == entries

    def test_align_up(self):
        """Kiểm tra hàm làm tròn căn biên 512 byte."""
        assert align_up(0) == 0
        assert align_up(1) == 512
        assert align_up(512) == 512
        assert align_up(513) == 1024


# ===========================================================================
# TẦNG 3: QUẢN LÝ VOLUME & PHỤC HỒI (volume)
# ===========================================================================
class TestVolume:
    """Kiểm thử tạo/mở volume, xác thực mật khẩu/máy, phát hiện giả mạo và tự sửa lỗi DRI."""

    def test_create_and_open_volume_roundtrip(self, tmp_path):
        """Kiểm tra tạo volume rỗng đúng kích thước và mở lại thành công."""
        dri = tmp_path / "MyFS.DRI"
        usb = tmp_path / "MyFS.USB"

        create_volume(str(dri), str(usb), "mat_khau_manh", kdf=FAST)

        assert dri.stat().st_size == C.DATA_REGION_OFFSET
        assert usb.stat().st_size == C.USB_TOTAL_SIZE

        vol = open_volume(str(dri), str(usb), "mat_khau_manh")
        assert len(vol.public_entries) == C.MAX_FILES
        assert len(vol.full_entries) == C.MAX_FILES
        assert all(e.state == C.STATE_EMPTY for e in vol.public_entries)
        assert all(e.state == C.STATE_EMPTY for e in vol.full_entries)

    def test_open_wrong_password(self, tmp_path):
        """Kiểm tra mở volume bằng mật khẩu sai ném WrongPasswordError."""
        dri = tmp_path / "MyFS.DRI"
        usb = tmp_path / "MyFS.USB"
        create_volume(str(dri), str(usb), "dung", kdf=FAST)

        with pytest.raises(WrongPasswordError):
            open_volume(str(dri), str(usb), "sai")

    def test_open_machine_mismatch(self, tmp_path):
        """Kiểm tra verify_machine=True từ chối mở trên máy khác machine_id_hash."""
        dri = tmp_path / "MyFS.DRI"
        usb = tmp_path / "MyFS.USB"
        create_volume(str(dri), str(usb), "pw", kdf=FAST, machine_id_hash=b"\x11" * 32)

        with pytest.raises(MyFSError):
            open_volume(str(dri), str(usb), "pw", verify_machine=True, machine_id_hash=b"\x22" * 32)

        vol = open_volume(str(dri), str(usb), "pw", verify_machine=False)
        assert vol.machine_id_hash == b"\x11" * 32

    def test_usb_tamper_detected(self, tmp_path):
        """Kiểm tra sửa 1 bit trong vùng mã hóa USB bị phát hiện qua thẻ GCM."""
        dri = tmp_path / "MyFS.DRI"
        usb = tmp_path / "MyFS.USB"
        create_volume(str(dri), str(usb), "pw", kdf=FAST)

        data = bytearray(usb.read_bytes())
        data[50] ^= 0xFF
        usb.write_bytes(bytes(data))

        with pytest.raises(IntegrityError):
            open_volume(str(dri), str(usb), "pw")

    def test_primary_header_corrupted_recovers_from_backup(self, tmp_path):
        """Kiểm tra header chính bị hỏng được tự động khôi phục từ bản sao header."""
        dri = tmp_path / "MyFS.DRI"
        usb = tmp_path / "MyFS.USB"
        create_volume(str(dri), str(usb), "pw", kdf=FAST)

        original_dri = dri.read_bytes()
        corrupted = bytearray(original_dri)
        corrupted[0:4] = b"XXXX"
        dri.write_bytes(bytes(corrupted))

        vol = open_volume(str(dri), str(usb), "pw")
        assert vol.header.volume_id == original_dri[8:24]
        assert dri.read_bytes()[:C.HEADER_SIZE] == original_dri[:C.HEADER_SIZE]

    def test_both_headers_corrupted_raises_integrity_error(self, tmp_path):
        """Kiểm tra cả header chính và bản sao bị sửa đều bị chặn bởi header_hash."""
        dri = tmp_path / "MyFS.DRI"
        usb = tmp_path / "MyFS.USB"
        create_volume(str(dri), str(usb), "pw", kdf=FAST)

        corrupted = bytearray(dri.read_bytes())
        corrupted[200] ^= 0x01
        corrupted[C.BACKUP_HEADER_OFFSET + 200] ^= 0x01
        dri.write_bytes(bytes(corrupted))

        with pytest.raises(IntegrityError):
            open_volume(str(dri), str(usb), "pw")

    def test_public_table_mismatch_usb_wins_and_repairs_dri(self, tmp_path):
        """Kiểm tra khi bảng công khai DRI lệch so với USB thì USB thắng và sửa lại DRI."""
        dri = tmp_path / "MyFS.DRI"
        usb = tmp_path / "MyFS.USB"
        create_volume(str(dri), str(usb), "pw", kdf=FAST)

        fake_entries = [PublicEntry() for _ in range(C.MAX_FILES)]
        fake_entries[0] = PublicEntry(C.STATE_USED, 0, 1234)
        fake_table = pack_public_table(fake_entries)

        dri_bytes = bytearray(dri.read_bytes())
        dri_bytes[C.PUBLIC_TABLE_OFFSET : C.PUBLIC_TABLE_OFFSET + C.PUBLIC_TABLE_SIZE] = fake_table
        dri.write_bytes(bytes(dri_bytes))

        vol = open_volume(str(dri), str(usb), "pw")
        assert vol.public_entries[0].state == C.STATE_EMPTY

        repaired_dri = dri.read_bytes()
        expected_empty = pack_public_table([PublicEntry() for _ in range(C.MAX_FILES)])
        assert repaired_dri[C.PUBLIC_TABLE_OFFSET : C.PUBLIC_TABLE_OFFSET + C.PUBLIC_TABLE_SIZE] == expected_empty
        assert repaired_dri[C.BACKUP_TABLE_OFFSET : C.BACKUP_TABLE_OFFSET + C.PUBLIC_TABLE_SIZE] == expected_empty

    def test_save_usb_changes_iv_every_time(self, tmp_path):
        """Kiểm tra mỗi lần gọi save_usb đều sinh nonce/IV mới và giữ nguyên kích thước USB."""
        dri = tmp_path / "MyFS.DRI"
        usb = tmp_path / "MyFS.USB"
        create_volume(str(dri), str(usb), "pw", kdf=FAST)

        iv_before = usb.read_bytes()[4:20]
        vol = open_volume(str(dri), str(usb), "pw")
        vol.save_usb()
        iv_after = usb.read_bytes()[4:20]

        assert iv_before != iv_after
        assert usb.stat().st_size == C.USB_TOTAL_SIZE

    def test_mismatched_dri_and_usb_pair(self, tmp_path):
        """Kiểm tra mở nhầm cặp DRI và USB từ hai volume khác nhau báo IntegrityError."""
        dri1, usb1 = tmp_path / "1.DRI", tmp_path / "1.USB"
        dri2, usb2 = tmp_path / "2.DRI", tmp_path / "2.USB"
        create_volume(str(dri1), str(usb1), "pw", kdf=FAST)
        create_volume(str(dri2), str(usb2), "pw", kdf=FAST)

        with pytest.raises(IntegrityError):
            open_volume(str(dri1), str(usb2), "pw")

    def test_usb_bad_magic(self, tmp_path):
        """Kiểm tra file USB sai magic MYFU báo FormatError."""
        dri = tmp_path / "MyFS.DRI"
        usb = tmp_path / "MyFS.USB"
        create_volume(str(dri), str(usb), "pw", kdf=FAST)

        bad_usb = bytearray(usb.read_bytes())
        bad_usb[:4] = b"NOPE"
        usb.write_bytes(bytes(bad_usb))

        with pytest.raises(FormatError):
            open_volume(str(dri), str(usb), "pw")


# ===========================================================================
# TẦNG 4: THAO TÁC IMPORT, EXPORT & MẬT KHẨU FILE (operations)
# ===========================================================================
class TestOperations:
    """Kiểm thử import/export cả 3 chế độ bảo vệ, giới hạn dung lượng, trùng tên và đổi mật khẩu."""

    def test_import_export_roundtrip_all_modes(self, tmp_path):
        """Kiểm tra import và export đủ 3 chế độ (0, 1, 2) và không lưu mật khẩu thô."""
        dri = tmp_path / "MyFS.DRI"
        usb = tmp_path / "MyFS.USB"
        create_volume(str(dri), str(usb), "vol_pw", kdf=FAST)

        src_dir = tmp_path / "src"
        out_dir = tmp_path / "out"
        src_dir.mkdir()

        f0 = src_dir / "plain.bin"
        f1 = src_dir / "vol_enc.txt"
        f2 = src_dir / "file_enc.txt"
        d0 = b"du lieu khong ma hoa " * 20
        d1 = "Nội dung bảo vệ bằng khóa volume".encode("utf-8")
        d2 = b"SECRET_PAYLOAD_1234567890" * 5

        f0.write_bytes(d0)
        f1.write_bytes(d1)
        f2.write_bytes(d2)

        vol = open_volume(str(dri), str(usb), "vol_pw")
        i0 = import_file(vol, str(f0), protection_mode=C.MODE_PLAIN)
        i1 = import_file(vol, str(f1), protection_mode=C.MODE_VOLUME_KEY)
        i2 = import_file(vol, str(f2), protection_mode=C.MODE_FILE_KEY, file_password="pw_rieng_khong_luu")
        vol.close()

        assert (i0, i1, i2) == (0, 1, 2)
        dri_bytes = dri.read_bytes()
        usb_bytes = usb.read_bytes()
        assert d0 in dri_bytes[C.DATA_REGION_OFFSET:]
        assert b"SECRET_PAYLOAD_1234567890" not in dri_bytes
        assert b"pw_rieng_khong_luu" not in dri_bytes
        assert b"pw_rieng_khong_luu" not in usb_bytes

        vol2 = open_volume(str(dri), str(usb), "vol_pw")
        p0 = export_file(vol2, i0, dest_dir=str(out_dir))
        p1 = export_file(vol2, i1, dest_dir=str(out_dir))
        p2 = export_file(vol2, i2, dest_dir=str(out_dir), file_password="pw_rieng_khong_luu")
        vol2.close()

        assert open(p0, "rb").read() == d0
        assert open(p1, "rb").read() == d1
        assert open(p2, "rb").read() == d2

    def test_import_same_content_different_ciphertext_and_length(self, tmp_path):
        """Kiểm tra import cùng nội dung + cùng mật khẩu vẫn cho IV, bản mã và kích thước khác nhau."""
        dri = tmp_path / "MyFS.DRI"
        usb = tmp_path / "MyFS.USB"
        create_volume(str(dri), str(usb), "vol_pw", kdf=FAST)

        sample = tmp_path / "same.txt"
        sample.write_bytes(b"same content every time")

        vol = open_volume(str(dri), str(usb), "vol_pw")
        indices = [
            import_file(vol, str(sample), protection_mode=C.MODE_FILE_KEY, file_password="same_pw")
            for _ in range(8)
        ]

        ivs = {vol.full_entries[i].file_iv for i in indices}
        sizes = {vol.full_entries[i].stored_size for i in indices}
        dri_bytes = dri.read_bytes()
        blocks = {
            dri_bytes[
                C.DATA_REGION_OFFSET + vol.full_entries[i].data_offset :
                C.DATA_REGION_OFFSET + vol.full_entries[i].data_offset + vol.full_entries[i].stored_size
            ]
            for i in indices
        }
        vol.close()

        assert len(ivs) == 8
        assert len(blocks) == 8
        assert len(sizes) > 1

    def test_import_file_limits_and_slot_priority(self, tmp_path, monkeypatch):
        """Kiểm tra giới hạn 100MB/1000MB, ưu tiên slot trống và hỏi xác nhận khi dùng lại slot đã xóa."""
        dri = tmp_path / "MyFS.DRI"
        usb = tmp_path / "MyFS.USB"
        create_volume(str(dri), str(usb), "pw", kdf=FAST)

        small = tmp_path / "small.txt"
        small.write_bytes(b"12345")
        medium = tmp_path / "medium.bin"
        medium.write_bytes(b"A" * 50)
        too_big = tmp_path / "huge.bin"
        too_big.write_bytes(b"B" * 120)

        monkeypatch.setattr(operations, "IMPORTANT_FILE_LIMIT", 20)
        monkeypatch.setattr(operations, "MAX_FILE_SIZE", 100)

        vol = open_volume(str(dri), str(usb), "pw")

        with pytest.raises(LimitError):
            import_file(vol, str(too_big))

        idx_med = import_file(vol, str(medium), protection_mode=C.MODE_FILE_KEY, file_password="ignored")
        assert vol.full_entries[idx_med].protection_mode == C.MODE_PLAIN

        for i in range(1, C.MAX_FILES - 1):
            vol.public_entries[i] = PublicEntry(state=C.STATE_USED, data_offset=0, stored_size=0)
            vol.full_entries[i] = FullEntry(state=C.STATE_USED, file_name=f"f{i}")
        vol.public_entries[5] = PublicEntry(state=C.STATE_DELETED, data_offset=0, stored_size=0)
        vol.full_entries[5] = FullEntry(state=C.STATE_DELETED, file_name="deleted_old.txt")
        vol.sync_dri_tables()
        vol.save_usb()

        idx_empty = import_file(vol, str(small))
        assert idx_empty == C.MAX_FILES - 1

        with pytest.raises(LimitError):
            import_file(vol, str(small), confirm_reuse_deleted=lambda _idx, _name: False)

        reused_info: list[tuple[int, str]] = []
        idx_reused = import_file(
            vol,
            str(small),
            confirm_reuse_deleted=lambda idx, name: reused_info.append((idx, name)) or True,
        )
        assert idx_reused == 5
        assert reused_info == [(5, "deleted_old.txt")]

        with pytest.raises(LimitError):
            import_file(vol, str(small))
        vol.close()

    def test_import_empty_file_and_vietnamese_name(self, tmp_path):
        """Kiểm tra import/export file rỗng 0 byte có tên tiếng Việt có dấu."""
        dri = tmp_path / "MyFS.DRI"
        usb = tmp_path / "MyFS.USB"
        create_volume(str(dri), str(usb), "pw", kdf=FAST)

        empty_f = tmp_path / "tập tin rỗng tiếng việt.txt"
        empty_f.write_bytes(b"")

        vol = open_volume(str(dri), str(usb), "pw")
        i0 = import_file(vol, str(empty_f), protection_mode=C.MODE_PLAIN)
        i2 = import_file(vol, str(empty_f), protection_mode=C.MODE_FILE_KEY, file_password="pw2")

        out_dir = tmp_path / "out"
        p0 = export_file(vol, i0, dest_dir=str(out_dir))
        p2 = export_file(vol, i2, dest_dir=str(out_dir), file_password="pw2", on_conflict="rename")
        vol.close()

        assert os.path.basename(p0) == "tập tin rỗng tiếng việt.txt"
        assert os.path.basename(p2) == "tập tin rỗng tiếng việt (1).txt"
        assert open(p0, "rb").read() == b""
        assert open(p2, "rb").read() == b""

    def test_export_wrong_password_and_tamper_detection(self, tmp_path):
        """Kiểm tra export phát hiện sai mật khẩu riêng, hỏng thẻ GCM và lệch SHA-256."""
        dri = tmp_path / "MyFS.DRI"
        usb = tmp_path / "MyFS.USB"
        create_volume(str(dri), str(usb), "pw", kdf=FAST)

        f0 = tmp_path / "p.bin"
        f2 = tmp_path / "s.bin"
        f0.write_bytes(b"plain_data_12345")
        f2.write_bytes(b"secret_data_12345")

        vol = open_volume(str(dri), str(usb), "pw")
        i0 = import_file(vol, str(f0), protection_mode=C.MODE_PLAIN)
        i2 = import_file(vol, str(f2), protection_mode=C.MODE_FILE_KEY, file_password="good")

        with pytest.raises(WrongPasswordError):
            export_file(vol, i2, dest_dir=str(tmp_path / "o1"), file_password="bad")

        off2 = C.DATA_REGION_OFFSET + vol.full_entries[i2].data_offset
        raw = bytearray(dri.read_bytes())
        raw[off2] ^= 0x01
        dri.write_bytes(bytes(raw))

        with pytest.raises(IntegrityError):
            export_file(vol, i2, dest_dir=str(tmp_path / "o2"), file_password="good")

        off0 = C.DATA_REGION_OFFSET + vol.full_entries[i0].data_offset
        raw = bytearray(dri.read_bytes())
        raw[off0] ^= 0xFF
        dri.write_bytes(bytes(raw))

        with pytest.raises(IntegrityError):
            export_file(vol, i0, dest_dir=str(tmp_path / "o3"))

        out_bad = export_file(vol, i0, dest_dir=str(tmp_path / "o4"), ignore_hash_mismatch=True)
        assert open(out_bad, "rb").read() != b"plain_data_12345"
        vol.close()

    def test_export_conflict_and_restore_original_path(self, tmp_path):
        """Kiểm tra khôi phục về thư mục gốc và các chế độ xử lý trùng tên (error/rename/overwrite)."""
        dri = tmp_path / "MyFS.DRI"
        usb = tmp_path / "MyFS.USB"
        create_volume(str(dri), str(usb), "pw", kdf=FAST)

        orig_dir = tmp_path / "orig_folder"
        orig_dir.mkdir()
        orig_file = orig_dir / "doc.txt"
        orig_file.write_bytes(b"original content")

        vol = open_volume(str(dri), str(usb), "pw")
        idx = import_file(vol, str(orig_file), protection_mode=C.MODE_VOLUME_KEY)

        orig_file.unlink()
        restored = export_file(vol, idx, restore_original_path=True)
        assert restored == str(orig_file)
        assert orig_file.read_bytes() == b"original content"

        with pytest.raises(FileExistsError):
            export_file(vol, idx, restore_original_path=True, on_conflict="error")

        renamed = export_file(vol, idx, restore_original_path=True, on_conflict="rename")
        assert renamed == str(orig_dir / "doc (1).txt")

        orig_file.write_bytes(b"changed outside")
        overwritten = export_file(vol, idx, restore_original_path=True, on_conflict="overwrite")
        assert overwritten == str(orig_file)
        assert orig_file.read_bytes() == b"original content"

        for p in orig_dir.iterdir():
            p.unlink()
        orig_dir.rmdir()
        with pytest.raises(FileNotFoundError):
            export_file(vol, idx, restore_original_path=True)
        vol.close()

    def test_set_file_password_transitions_and_reencrypts(self, tmp_path, monkeypatch):
        """Kiểm tra đặt/đổi mật khẩu từ mode 0, 1, 2 -> mode 2, xóa khối cũ và chặn file > 100MB."""
        dri = tmp_path / "MyFS.DRI"
        usb = tmp_path / "MyFS.USB"
        create_volume(str(dri), str(usb), "vol_pw", kdf=FAST)

        f0 = tmp_path / "from_plain.txt"
        f1 = tmp_path / "from_vol.txt"
        f_big = tmp_path / "big_plain.bin"
        f0.write_bytes(b"PLAIN_DATA_SHOULD_BE_WIPED")
        f1.write_bytes(b"volume protected content")
        f_big.write_bytes(b"Z" * 50)

        vol = open_volume(str(dri), str(usb), "vol_pw")
        i0 = import_file(vol, str(f0), protection_mode=C.MODE_PLAIN)
        i1 = import_file(vol, str(f1), protection_mode=C.MODE_VOLUME_KEY)

        set_file_password(vol, i0, "pw_new_0")
        assert vol.full_entries[i0].protection_mode == C.MODE_FILE_KEY
        assert b"PLAIN_DATA_SHOULD_BE_WIPED" not in dri.read_bytes()

        set_file_password(vol, i1, "pw_new_1")
        old_iv = vol.full_entries[i1].file_iv
        old_salt = vol.full_entries[i1].file_salt

        with pytest.raises(WrongPasswordError):
            set_file_password(vol, i1, "pw_new_2", old_password="wrong")

        set_file_password(vol, i1, "pw_new_2", old_password="pw_new_1")
        assert vol.full_entries[i1].file_iv != old_iv
        assert vol.full_entries[i1].file_salt != old_salt

        with pytest.raises(WrongPasswordError):
            export_file(vol, i1, dest_dir=str(tmp_path / "e1"), file_password="pw_new_1")

        out1 = export_file(vol, i1, dest_dir=str(tmp_path / "e2"), file_password="pw_new_2")
        assert open(out1, "rb").read() == b"volume protected content"

        monkeypatch.setattr(operations, "IMPORTANT_FILE_LIMIT", 20)
        i_big = import_file(vol, str(f_big), protection_mode=C.MODE_PLAIN)
        with pytest.raises(LimitError):
            set_file_password(vol, i_big, "pw_fail")
        vol.close()


# ===========================================================================
# TẦNG 5: XÓA THƯỜNG, XÓA VĨNH VIỄN & PHỤC HỒI (deletion)
# ===========================================================================
class TestDeletion:
    """Kiểm thử toàn diện xóa thường, xóa vĩnh viễn, phục hồi và kịch bản mất điện."""

    # --- Xóa thường ---
    def test_delete_hides_file_and_keeps_data(self, tmp_path, paths):
        """Xóa thường ẩn file khỏi list_files, đưa vào list_deleted_files và giữ nguyên dữ liệu."""
        dri, usb = paths
        vol = open_volume(dri, usb, VOL_PW)
        idx = import_file(vol, _src(tmp_path, "a.txt", b"noi dung A"), protection_mode=C.MODE_VOLUME_KEY)
        entry = vol.full_entries[idx]
        block_before = _block(dri, entry)

        delete_file(vol, idx)

        assert list_files(vol) == []
        deleted = list_deleted_files(vol)
        assert [d["index"] for d in deleted] == [idx]
        assert deleted[0]["file_name"] == "a.txt"
        assert _block(dri, vol.full_entries[idx]) == block_before
        vol.close()

    def test_delete_persists_in_dri_and_usb(self, tmp_path, paths):
        """Trạng thái STATE_DELETED và thông tin giải mã còn bền vững sau khi đóng/mở lại."""
        dri, usb = paths
        vol = open_volume(dri, usb, VOL_PW)
        idx = import_file(vol, _src(tmp_path, "a.txt", b"abc"))
        delete_file(vol, idx)
        vol.close()

        vol2 = open_volume(dri, usb, VOL_PW)
        assert vol2.full_entries[idx].state == C.STATE_DELETED
        assert vol2.public_entries[idx].state == C.STATE_DELETED
        assert vol2.full_entries[idx].file_name == "a.txt"
        assert vol2.full_entries[idx].content_hash != bytes(32)
        vol2.close()

    def test_delete_invalid_states(self, tmp_path, paths):
        """Từ chối xóa mục trống, chỉ số ngoài phạm vi hoặc mục đã xóa trước đó."""
        dri, usb = paths
        vol = open_volume(dri, usb, VOL_PW)
        with pytest.raises(MyFSError):
            delete_file(vol, 0)
        with pytest.raises(MyFSError):
            delete_file(vol, 999)
        with pytest.raises(MyFSError):
            delete_file(vol, -1)
        idx = import_file(vol, _src(tmp_path, "a.txt", b"abc"))
        delete_file(vol, idx)
        with pytest.raises(MyFSError):
            delete_file(vol, idx)
        vol.close()

    def test_closed_volume_rejected(self, tmp_path, paths):
        """Từ chối thao tác xóa khi volume đã đóng."""
        dri, usb = paths
        vol = open_volume(dri, usb, VOL_PW)
        idx = import_file(vol, _src(tmp_path, "a.txt", b"abc"))
        vol.close()
        with pytest.raises(MyFSError):
            delete_file(vol, idx)

    # --- Phục hồi ---
    def test_recover_all_modes_roundtrip(self, tmp_path, paths):
        """Phục hồi thành công cả 3 chế độ (0, 1, 2) và export lại nguyên vẹn nội dung."""
        dri, usb = paths
        d0, d1, d2 = b"plain " * 30, "Nội dung khóa volume".encode("utf-8"), b"SECRET" * 40
        vol = open_volume(dri, usb, VOL_PW)
        i0 = import_file(vol, _src(tmp_path, "p.bin", d0), protection_mode=C.MODE_PLAIN)
        i1 = import_file(vol, _src(tmp_path, "v.txt", d1), protection_mode=C.MODE_VOLUME_KEY)
        i2 = import_file(vol, _src(tmp_path, "f.bin", d2), protection_mode=C.MODE_FILE_KEY, file_password="pw2")
        for i in (i0, i1, i2):
            delete_file(vol, i)
        assert list_files(vol) == []

        recover_file(vol, i0)
        recover_file(vol, i1)
        recover_file(vol, i2, file_password="pw2")
        vol.close()

        vol2 = open_volume(dri, usb, VOL_PW)
        assert [it["index"] for it in list_files(vol2)] == [i0, i1, i2]
        assert list_deleted_files(vol2) == []
        out = tmp_path / "out"
        assert open(export_file(vol2, i0, dest_dir=str(out)), "rb").read() == d0
        assert open(export_file(vol2, i1, dest_dir=str(out)), "rb").read() == d1
        assert open(export_file(vol2, i2, dest_dir=str(out), file_password="pw2"), "rb").read() == d2
        vol2.close()

    def test_recover_mode2_wrong_password_keeps_deleted(self, tmp_path, paths):
        """Phục hồi file chế độ 2 thiếu/sai mật khẩu sẽ ném WrongPasswordError và giữ nguyên ĐÃ XÓA."""
        dri, usb = paths
        vol = open_volume(dri, usb, VOL_PW)
        idx = import_file(
            vol, _src(tmp_path, "f.bin", b"secret"), protection_mode=C.MODE_FILE_KEY, file_password="good"
        )
        delete_file(vol, idx)
        with pytest.raises(WrongPasswordError):
            recover_file(vol, idx, file_password="bad")
        with pytest.raises(WrongPasswordError):
            recover_file(vol, idx)
        assert vol.full_entries[idx].state == C.STATE_DELETED
        recover_file(vol, idx, file_password="good")
        assert vol.full_entries[idx].state == C.STATE_USED
        vol.close()

    @pytest.mark.parametrize("mode", [C.MODE_PLAIN, C.MODE_VOLUME_KEY, C.MODE_FILE_KEY])
    def test_recover_fails_when_data_overwritten(self, tmp_path, paths, mode):
        """Phát hiện dữ liệu bị ghi đè/hỏng ở mọi chế độ và từ chối phục hồi."""
        dri, usb = paths
        vol = open_volume(dri, usb, VOL_PW)
        idx = import_file(
            vol,
            _src(tmp_path, "a.bin", b"du lieu quan trong" * 10),
            protection_mode=mode,
            file_password="pw",
        )
        delete_file(vol, idx)
        _corrupt_block(dri, vol.full_entries[idx])

        with pytest.raises(IntegrityError):
            recover_file(vol, idx, file_password="pw")
        assert vol.full_entries[idx].state == C.STATE_DELETED
        vol.close()

    def test_recover_blocked_by_overlap_with_used_file(self, tmp_path, paths):
        """Không cho phép phục hồi nếu khối dữ liệu đã chồng lên một file đang dùng."""
        dri, usb = paths
        vol = open_volume(dri, usb, VOL_PW)
        idx = import_file(vol, _src(tmp_path, "a.txt", b"abc" * 100))
        delete_file(vol, idx)
        old = vol.full_entries[idx]
        vol.full_entries[5] = FullEntry(
            state=C.STATE_USED,
            data_offset=old.data_offset,
            stored_size=old.stored_size,
            file_name="chiem_cho.txt",
        )
        vol.public_entries[5] = PublicEntry(C.STATE_USED, old.data_offset, old.stored_size)
        with pytest.raises(IntegrityError):
            recover_file(vol, idx)
        assert vol.full_entries[idx].state == C.STATE_DELETED
        vol.close()

    def test_recover_invalid_states(self, tmp_path, paths):
        """Từ chối phục hồi mục trống hoặc mục đang ở trạng thái ĐANG DÙNG."""
        dri, usb = paths
        vol = open_volume(dri, usb, VOL_PW)
        with pytest.raises(MyFSError):
            recover_file(vol, 0)
        idx = import_file(vol, _src(tmp_path, "a.txt", b"abc"))
        with pytest.raises(MyFSError):
            recover_file(vol, idx)
        vol.close()

    def test_recover_empty_file(self, tmp_path, paths):
        """Phục hồi thành công file rỗng 0 byte ở chế độ 0 và chế độ 1."""
        dri, usb = paths
        vol = open_volume(dri, usb, VOL_PW)
        i0 = import_file(vol, _src(tmp_path, "rong0.txt", b""), protection_mode=C.MODE_PLAIN)
        i1 = import_file(vol, _src(tmp_path, "rong1.txt", b""), protection_mode=C.MODE_VOLUME_KEY)
        delete_file(vol, i0)
        delete_file(vol, i1)
        recover_file(vol, i0)
        recover_file(vol, i1)
        assert [it["index"] for it in list_files(vol)] == [i0, i1]
        vol.close()

    # --- Xóa vĩnh viễn ---
    def test_mode0_plaintext_is_wiped_and_entry_cleared(self, tmp_path, paths):
        """Xóa vĩnh viễn chế độ 0 phải ghi đè sạch plaintext trong DRI và xóa sạch metadata."""
        dri, usb = paths
        marker = b"MARKER_BI_MAT_KHONG_DUOC_CON_LAI_" * 20
        vol = open_volume(dri, usb, VOL_PW)
        idx = import_file(vol, _src(tmp_path, "m.bin", marker), protection_mode=C.MODE_PLAIN)
        assert marker in open(dri, "rb").read()

        assert permanent_delete_file(vol, idx) is True

        assert marker not in open(dri, "rb").read()
        e = vol.full_entries[idx]
        assert e.state == C.STATE_EMPTY and e.file_name == "" and e.original_path == ""
        assert e.file_salt == bytes(16) and e.file_iv == bytes(16) and e.content_hash == bytes(32)
        assert vol.public_entries[idx] == PublicEntry()
        vol.close()

        vol2 = open_volume(dri, usb, VOL_PW)
        assert vol2.full_entries[idx].state == C.STATE_EMPTY
        assert list_files(vol2) == [] and list_deleted_files(vol2) == []
        vol2.close()

    @pytest.mark.parametrize("mode", [C.MODE_VOLUME_KEY, C.MODE_FILE_KEY])
    def test_encrypted_block_is_overwritten(self, tmp_path, paths, mode):
        """Xóa vĩnh viễn file mã hóa (mode 1, 2) phải ghi đè làm thay đổi khối dữ liệu cũ."""
        dri, usb = paths
        vol = open_volume(dri, usb, VOL_PW)
        idx = import_file(
            vol, _src(tmp_path, "e.bin", b"abc" * 200), protection_mode=mode, file_password="pw"
        )
        old_entry = vol.full_entries[idx]
        before = _block(dri, old_entry)
        permanent_delete_file(vol, idx)
        assert _block(dri, old_entry) != before
        vol.close()

    def test_cannot_recover_after_permanent_delete(self, tmp_path, paths):
        """Không thể phục hồi sau khi đã xóa vĩnh viễn."""
        dri, usb = paths
        vol = open_volume(dri, usb, VOL_PW)
        idx = import_file(vol, _src(tmp_path, "a.txt", b"abc"))
        permanent_delete_file(vol, idx)
        with pytest.raises(MyFSError):
            recover_file(vol, idx)
        vol.close()

    def test_permanent_delete_from_deleted_state(self, tmp_path, paths):
        """Có thể xóa vĩnh viễn trực tiếp một mục đang ở trạng thái ĐÃ XÓA."""
        dri, usb = paths
        vol = open_volume(dri, usb, VOL_PW)
        idx = import_file(vol, _src(tmp_path, "a.bin", b"data" * 50), protection_mode=C.MODE_PLAIN)
        delete_file(vol, idx)
        assert permanent_delete_file(vol, idx) is True
        assert vol.full_entries[idx].state == C.STATE_EMPTY
        vol.close()

    def test_permanent_delete_invalid_states(self, tmp_path, paths):
        """Từ chối xóa vĩnh viễn mục trống hoặc chỉ số ngoài phạm vi."""
        dri, usb = paths
        vol = open_volume(dri, usb, VOL_PW)
        with pytest.raises(MyFSError):
            permanent_delete_file(vol, 0)
        with pytest.raises(MyFSError):
            permanent_delete_file(vol, 127)
        vol.close()

    def test_slot_is_reused_first_after_permanent_delete(self, tmp_path, paths):
        """Slot được giải phóng bởi permanent_delete_file trở về TRỐNG và được cấp phát lại đầu tiên."""
        dri, usb = paths
        vol = open_volume(dri, usb, VOL_PW)
        a = import_file(vol, _src(tmp_path, "a.txt", b"a"))
        b = import_file(vol, _src(tmp_path, "b.txt", b"b"))
        permanent_delete_file(vol, a)
        c = import_file(vol, _src(tmp_path, "c.txt", b"c"))
        assert (a, b, c) == (0, 1, 0)
        vol.close()

    def test_other_files_untouched(self, tmp_path, paths):
        """Xóa vĩnh viễn một file không làm ảnh hưởng đến dữ liệu của các file khác."""
        dri, usb = paths
        keep = b"GIU_LAI_" * 100
        vol = open_volume(dri, usb, VOL_PW)
        i_keep = import_file(vol, _src(tmp_path, "keep.bin", keep), protection_mode=C.MODE_PLAIN)
        i_del = import_file(vol, _src(tmp_path, "del.bin", b"XOA_" * 100), protection_mode=C.MODE_PLAIN)
        permanent_delete_file(vol, i_del)
        out = export_file(vol, i_keep, dest_dir=str(tmp_path / "o"))
        assert open(out, "rb").read() == keep
        vol.close()

    def test_overlap_skips_wipe_and_protects_other_file(self, tmp_path, paths):
        """Nếu khối dữ liệu chồng lấn mục khác, permanent_delete_file bỏ qua ghi đè và trả về False."""
        dri, usb = paths
        data = b"CHUNG_CHO_" * 60
        vol = open_volume(dri, usb, VOL_PW)
        idx = import_file(vol, _src(tmp_path, "a.bin", data), protection_mode=C.MODE_PLAIN)
        old = vol.full_entries[idx]
        vol.full_entries[7] = FullEntry(
            state=C.STATE_USED,
            data_offset=old.data_offset,
            stored_size=old.stored_size,
            file_name="chung.bin",
        )
        vol.public_entries[7] = PublicEntry(C.STATE_USED, old.data_offset, old.stored_size)

        assert permanent_delete_file(vol, idx) is False
        assert data in open(dri, "rb").read()
        assert vol.full_entries[idx].state == C.STATE_EMPTY
        vol.close()

    def test_crash_after_step1_leaves_recoverable_deleted(self, tmp_path, paths, monkeypatch):
        """Mất điện sau bước 1 (đã đánh dấu ĐÃ XÓA, chưa ghi đè): file vẫn phục hồi được."""
        dri, usb = paths
        data = b"con nguyen" * 50
        vol = open_volume(dri, usb, VOL_PW)
        idx = import_file(vol, _src(tmp_path, "a.bin", data), protection_mode=C.MODE_PLAIN)

        def boom(*_a, **_k):
            raise RuntimeError("mất điện")

        monkeypatch.setattr(deletion, "_wipe_block", boom)
        with pytest.raises(RuntimeError):
            permanent_delete_file(vol, idx)
        vol.close()
        monkeypatch.undo()

        vol2 = open_volume(dri, usb, VOL_PW)
        assert vol2.full_entries[idx].state == C.STATE_DELETED
        recover_file(vol2, idx)
        out = export_file(vol2, idx, dest_dir=str(tmp_path / "o"))
        assert open(out, "rb").read() == data
        vol2.close()

    def test_crash_during_wipe_is_detected_on_recover(self, tmp_path, paths):
        """Ghi đè dở dang (chỉ đè 1 phần khối): recover phải phát hiện lệch SHA-256 và từ chối."""
        dri, usb = paths
        vol = open_volume(dri, usb, VOL_PW)
        idx = import_file(vol, _src(tmp_path, "a.bin", b"A" * 3000), protection_mode=C.MODE_PLAIN)
        delete_file(vol, idx)
        entry = vol.full_entries[idx]
        with open(dri, "r+b") as f:
            f.seek(C.DATA_REGION_OFFSET + entry.data_offset)
            f.write(b"\x00" * 100)
        with pytest.raises(IntegrityError):
            recover_file(vol, idx)
        vol.close()


# ===========================================================================
# TẦNG 6: THAO TÁC FILE & GIAO DIỆN CLI (operations + deletion + cli)
# ===========================================================================
class TestCliAndList:
    """Kiểm thử list_files và luồng tương tác đầy đủ của giao diện dòng lệnh CLI."""

    def _run(self, monkeypatch, argv, passwords=(), answers=()):
        """Hàm phụ trợ giả lập nhập mật khẩu và input() khi gọi cli.main."""
        pw_iter, ans_iter = iter(passwords), iter(answers)
        monkeypatch.setattr(getpass, "getpass", lambda _p="": next(pw_iter))
        monkeypatch.setattr("builtins.input", lambda _p="": next(ans_iter))
        return cli.main(argv)

    def test_list_files_filters_only_used_entries(self, tmp_path):
        """list_files chỉ trả về các mục STATE_USED và bỏ qua STATE_DELETED/EMPTY."""
        dri = tmp_path / "MyFS.DRI"
        usb = tmp_path / "MyFS.USB"
        create_volume(str(dri), str(usb), "pw", kdf=FAST)

        vol = open_volume(str(dri), str(usb), "pw")
        assert list_files(vol) == []

        vol.full_entries[0] = FullEntry(
            state=C.STATE_USED,
            protection_mode=C.MODE_FILE_KEY,
            original_size=1234,
            stored_size=1300,
            modified_time=1_700_000_000_000_000_000,
            file_name="bao_cao.pdf",
            original_path=r"C:\Docs",
        )
        vol.full_entries[1] = FullEntry(state=C.STATE_DELETED, file_name="da_xoa.txt")
        vol.save_usb()
        vol.close()

        vol2 = open_volume(str(dri), str(usb), "pw")
        items = list_files(vol2)
        vol2.close()

        assert len(items) == 1
        assert items[0]["index"] == 0
        assert items[0]["file_name"] == "bao_cao.pdf"
        assert items[0]["original_size"] == 1234
        assert items[0]["protection_mode"] == C.MODE_FILE_KEY
        assert items[0]["original_path"] == r"C:\Docs"

    def test_cli_create_and_list(self, tmp_path, monkeypatch, capsys):
        """Kiểm tra lệnh create tạo volume và lệnh list in thông báo khi volume rỗng."""
        dri = tmp_path / "MyFS.DRI"
        usb = tmp_path / "MyFS.USB"

        passwords = iter(["matkhau123", "matkhau123", "matkhau123"])
        monkeypatch.setattr(getpass, "getpass", lambda _prompt="": next(passwords))

        rc_create = cli.main(["create", "--dri", str(dri), "--usb", str(usb)])
        assert rc_create == 0
        assert dri.is_file() and usb.is_file()

        rc_list = cli.main(["list", "--dri", str(dri), "--usb", str(usb)])
        assert rc_list == 0
        assert "Volume chưa có tập tin nào" in capsys.readouterr().out

    def test_cli_create_password_mismatch(self, tmp_path, monkeypatch, capsys):
        """Kiểm tra lệnh create báo lỗi mã thoát 1 khi hai lần nhập mật khẩu không khớp."""
        dri = tmp_path / "MyFS.DRI"
        usb = tmp_path / "MyFS.USB"

        passwords = iter(["matkhau1", "matkhau2"])
        monkeypatch.setattr(getpass, "getpass", lambda _prompt="": next(passwords))

        rc = cli.main(["create", "--dri", str(dri), "--usb", str(usb)])
        assert rc == 1
        assert "không khớp" in capsys.readouterr().err
        assert not dri.exists() and not usb.exists()

    def test_cli_not_implemented_handling(self, tmp_path, monkeypatch, capsys):
        """Kiểm tra CLI trả mã thoát 2 khi gặp NotImplementedError."""
        dri = tmp_path / "MyFS.DRI"
        usb = tmp_path / "MyFS.USB"
        create_volume(str(dri), str(usb), "pw", kdf=FAST)

        dummy = tmp_path / "a.txt"
        dummy.write_text("hello", encoding="utf-8")

        def _stub(*_args, **_kwargs):
            raise NotImplementedError("chưa cài đặt")

        monkeypatch.setattr(cli, "import_file", _stub)
        monkeypatch.setattr(getpass, "getpass", lambda _prompt="": "pw")

        rc = cli.main(["import", "--dri", str(dri), "--usb", str(usb), str(dummy)])
        assert rc == 2
        assert "[chưa làm]" in capsys.readouterr().err

    def test_cli_import_set_password_and_export_flow(self, tmp_path, monkeypatch, capsys):
        """Kiểm tra quy trình end-to-end qua CLI: import -> list -> set-password -> export."""
        dri = tmp_path / "MyFS.DRI"
        usb = tmp_path / "MyFS.USB"
        create_volume(str(dri), str(usb), "vol_pw", kdf=FAST)

        src_file = tmp_path / "note.txt"
        src_file.write_text("Nội dung đồ án MyFS", encoding="utf-8")
        out_dir = tmp_path / "exported"

        pw_import = iter(["vol_pw"])
        monkeypatch.setattr(getpass, "getpass", lambda _prompt="": next(pw_import))
        assert cli.main(["import", "--dri", str(dri), "--usb", str(usb), str(src_file)]) == 0
        assert "Đã import vào mục #0" in capsys.readouterr().out

        pw_list = iter(["vol_pw"])
        monkeypatch.setattr(getpass, "getpass", lambda _prompt="": next(pw_list))
        assert cli.main(["list", "--dri", str(dri), "--usb", str(usb)]) == 0
        assert "note.txt" in capsys.readouterr().out

        pw_set = iter(["vol_pw", "file_pw_1", "file_pw_1"])
        monkeypatch.setattr(getpass, "getpass", lambda _prompt="": next(pw_set))
        assert cli.main(["set-password", "--dri", str(dri), "--usb", str(usb), "0"]) == 0
        assert "Đã cập nhật mật khẩu cho mục #0" in capsys.readouterr().out

        pw_export = iter(["vol_pw", "file_pw_1"])
        monkeypatch.setattr(getpass, "getpass", lambda _prompt="": next(pw_export))
        assert (
            cli.main(["export", "--dri", str(dri), "--usb", str(usb), "0", "--dest", str(out_dir)])
            == 0
        )
        assert (out_dir / "note.txt").read_text(encoding="utf-8") == "Nội dung đồ án MyFS"

    def test_cli_export_conflict_rename(self, tmp_path, monkeypatch):
        """Kiểm tra CLI xử lý trùng file khi export bằng lựa chọn đổi tên ('đ')."""
        dri = tmp_path / "MyFS.DRI"
        usb = tmp_path / "MyFS.USB"
        create_volume(str(dri), str(usb), "vol_pw", kdf=FAST)

        src_file = tmp_path / "dup.txt"
        src_file.write_bytes(b"hello_dup")
        out_dir = tmp_path / "out"
        out_dir.mkdir()
        (out_dir / "dup.txt").write_bytes(b"existing")

        vol = open_volume(str(dri), str(usb), "vol_pw")
        import_file(vol, str(src_file), protection_mode=C.MODE_VOLUME_KEY)
        vol.close()

        monkeypatch.setattr(getpass, "getpass", lambda _prompt="": "vol_pw")
        monkeypatch.setattr("builtins.input", lambda _prompt="": "đ")

        rc = cli.main(["export", "--dri", str(dri), "--usb", str(usb), "0", "--dest", str(out_dir)])
        assert rc == 0
        assert (out_dir / "dup.txt").read_bytes() == b"existing"
        assert (out_dir / "dup (1).txt").read_bytes() == b"hello_dup"

    def test_delete_list_deleted_recover_flow(self, tmp_path, paths, monkeypatch, capsys):
        """Kiểm tra luồng CLI: import -> delete -> list --deleted -> recover -> list."""
        dri, usb = paths
        src = _src(tmp_path, "note.txt", b"Noi dung ghi chu")
        base = ["--dri", dri, "--usb", usb]

        assert self._run(monkeypatch, ["import", *base, src], [VOL_PW]) == 0
        capsys.readouterr()

        assert self._run(monkeypatch, ["delete", *base, "0"], [VOL_PW]) == 0
        assert "Đã xóa mục #0" in capsys.readouterr().out

        assert self._run(monkeypatch, ["list", *base], [VOL_PW]) == 0
        assert "Volume chưa có tập tin nào" in capsys.readouterr().out

        assert self._run(monkeypatch, ["list", *base, "--deleted"], [VOL_PW]) == 0
        assert "note.txt" in capsys.readouterr().out

        assert self._run(monkeypatch, ["recover", *base, "0"], [VOL_PW]) == 0
        assert "Đã phục hồi mục #0" in capsys.readouterr().out

        assert self._run(monkeypatch, ["list", *base], [VOL_PW]) == 0
        assert "note.txt" in capsys.readouterr().out

    def test_recover_mode2_prompts_file_password(self, tmp_path, paths, monkeypatch, capsys):
        """Kiểm tra lệnh recover hỏi mật khẩu riêng đối với file chế độ 2."""
        dri, usb = paths
        src = _src(tmp_path, "s.txt", b"bi mat")
        base = ["--dri", dri, "--usb", usb]
        assert self._run(
            monkeypatch, ["import", *base, "--mode", "2", src], [VOL_PW, "fpw", "fpw"]
        ) == 0
        assert self._run(monkeypatch, ["delete", *base, "0"], [VOL_PW]) == 0
        capsys.readouterr()
        assert self._run(monkeypatch, ["recover", *base, "0"], [VOL_PW, "sai"]) == 1
        assert "Sai mật khẩu riêng" in capsys.readouterr().err
        assert self._run(monkeypatch, ["recover", *base, "0"], [VOL_PW, "fpw"]) == 0

    def test_permanent_delete_requires_confirmation(self, tmp_path, paths, monkeypatch, capsys):
        """Kiểm tra delete --permanent yêu cầu xác nhận y/n và hủy khi chọn n."""
        dri, usb = paths
        src = _src(tmp_path, "x.txt", b"xxxx")
        base = ["--dri", dri, "--usb", usb]
        assert self._run(monkeypatch, ["import", *base, src], [VOL_PW]) == 0
        capsys.readouterr()

        assert self._run(monkeypatch, ["delete", *base, "0", "--permanent"], [VOL_PW], ["n"]) == 1
        assert "Đã hủy xóa vĩnh viễn" in capsys.readouterr().out
        assert self._run(monkeypatch, ["list", *base], [VOL_PW]) == 0
        assert "x.txt" in capsys.readouterr().out

        assert self._run(monkeypatch, ["delete", *base, "0", "--permanent"], [VOL_PW], ["y"]) == 0
        assert "Đã xóa vĩnh viễn mục #0" in capsys.readouterr().out
        assert self._run(monkeypatch, ["list", *base, "--deleted"], [VOL_PW]) == 0
        assert "Không có tập tin nào đã xóa" in capsys.readouterr().out

    def test_permanent_delete_yes_flag_skips_prompt(self, tmp_path, paths, monkeypatch, capsys):
        """Kiểm tra cờ --yes bỏ qua bước hỏi xác nhận khi xóa vĩnh viễn."""
        dri, usb = paths
        src = _src(tmp_path, "x.txt", b"xxxx")
        base = ["--dri", dri, "--usb", usb]
        assert self._run(monkeypatch, ["import", *base, src], [VOL_PW]) == 0
        assert self._run(monkeypatch, ["delete", *base, "0", "--permanent", "--yes"], [VOL_PW]) == 0

    def test_cli_errors_return_code_1(self, paths, monkeypatch, capsys):
        """Kiểm tra CLI in lỗi ra stderr và trả mã thoát 1 khi thao tác trên mục trống."""
        dri, usb = paths
        base = ["--dri", dri, "--usb", usb]
        assert self._run(monkeypatch, ["delete", *base, "0"], [VOL_PW]) == 1
        assert "Lỗi:" in capsys.readouterr().err
        assert self._run(monkeypatch, ["recover", *base, "0"], [VOL_PW]) == 1


# ===========================================================================
# TRÌNH ĐIỀU PHỐI CHẠY TEST THEO TẦNG & BÁO CÁO TỔNG HỢP
# ===========================================================================
@dataclass(frozen=True)
class LayerSpec:
    """Mô tả cấu hình một tầng kiểm thử (khóa CLI, tiêu đề và tên class pytest)."""

    key: str
    title: str
    class_name: str


LAYERS: tuple[LayerSpec, ...] = (
    LayerSpec("crypto", "Mật mã (KDF, AES-GCM, Padding, SHA-256)", "TestCrypto"),
    LayerSpec("structs", "Cấu trúc nhị phân (DRI & USB)", "TestStructs"),
    LayerSpec("volume", "Quản lý Volume & Tự phục hồi", "TestVolume"),
    LayerSpec("ops", "Thao tác Import, Export & Mật khẩu file", "TestOperations"),
    LayerSpec("deletion", "Xóa thường, xóa vĩnh viễn & Phục hồi", "TestDeletion"),
    LayerSpec("cli", "Thao tác list_files & Giao diện CLI", "TestCliAndList"),
)
LAYER_BY_KEY: dict[str, LayerSpec] = {layer.key: layer for layer in LAYERS}


class _LayerStatsPlugin:
    """Plugin pytest nội bộ dùng để thống kê chính xác pass/fail/skip/error của từng tầng."""

    def __init__(self) -> None:
        """Khởi tạo các bộ đếm kết quả kiểm thử về 0."""
        self.passed = 0
        self.failed = 0
        self.skipped = 0
        self.errors = 0

    def pytest_runtest_logreport(self, report: pytest.TestReport) -> None:
        """Hook của pytest nhận báo cáo từng pha (setup/call/teardown) và cộng dồn số liệu."""
        if report.when == "call":
            if report.passed:
                self.passed += 1
            elif report.failed:
                self.failed += 1
            elif report.skipped:
                self.skipped += 1
        elif report.when in ("setup", "teardown"):
            if report.failed:
                self.errors += 1
            elif report.skipped and report.when == "setup":
                self.skipped += 1


@dataclass
class LayerResult:
    """Lưu kết quả chạy kiểm thử và thời gian thực thi của một tầng."""

    layer: LayerSpec
    passed: int = 0
    failed: int = 0
    skipped: int = 0
    errors: int = 0
    duration: float = 0.0
    exit_code: int = 0

    @property
    def total(self) -> int:
        """Tổng số trường hợp kiểm thử được ghi nhận trong tầng."""
        return self.passed + self.failed + self.skipped + self.errors

    @property
    def status(self) -> str:
        """Trạng thái tổng kết của tầng: PASS, FAIL hoặc NO_MATCH."""
        if self.exit_code == 5 and self.total == 0:
            return "NO_MATCH"
        if self.failed == 0 and self.errors == 0 and self.exit_code == 0:
            return "PASS"
        return "FAIL"


def _resolve_layers(suites: list[str]) -> list[LayerSpec]:
    """Chuyển danh sách tên suite từ tham số CLI thành danh sách LayerSpec không trùng lặp."""
    if not suites or "all" in suites:
        return list(LAYERS)
    selected: list[LayerSpec] = []
    seen: set[str] = set()
    for key in suites:
        if key not in seen:
            selected.append(LAYER_BY_KEY[key])
            seen.add(key)
    return selected


def run_layers(
    suites: list[str],
    keyword: str | None = None,
    quiet: bool = False,
    collect_only: bool = False,
) -> int:
    """Chạy lần lượt các tầng đã chọn qua pytest, in báo cáo từng tầng và bảng tổng hợp cuối."""
    selected_layers = _resolve_layers(suites)
    results: list[LayerResult] = []

    for idx, layer in enumerate(selected_layers, start=1):
        print("\n" + "=" * 78)
        print(f"[TẦNG {idx}/{len(selected_layers)}: {layer.key.upper()}] {layer.title} ({layer.class_name})")
        print("=" * 78)

        node_target = f"{_THIS_FILE}::{layer.class_name}"
        stats = _LayerStatsPlugin()
        pytest_args = [node_target, "--no-header"]
        if quiet:
            pytest_args.extend(["-q", "--tb=short"])
        else:
            pytest_args.append("-v")
        if keyword:
            pytest_args.extend(["-k", keyword])
        if collect_only:
            pytest_args.append("--collect-only")

        start = time.perf_counter()
        exit_code = int(pytest.main(pytest_args, plugins=[stats]))
        elapsed = time.perf_counter() - start

        res = LayerResult(
            layer=layer,
            passed=stats.passed,
            failed=stats.failed,
            skipped=stats.skipped,
            errors=stats.errors,
            duration=elapsed,
            exit_code=exit_code,
        )
        results.append(res)

        if not collect_only:
            print(
                f"--> Kết quả tầng [{layer.key}]: {res.status} | "
                f"pass={res.passed}, fail={res.failed}, skip={res.skipped}, err={res.errors} "
                f"({res.duration:.2f}s)"
            )

    if collect_only:
        return 0 if all(r.exit_code in (0, 5) for r in results) else 1

    print("\n" + "=" * 86)
    print("TỔNG HỢP KẾT QUẢ KIỂM THỬ TỪNG TẦNG")
    print("=" * 86)
    print(f"{'Tầng':<9} {'Lớp test':<18} {'Pass':>5} {'Fail':>5} {'Skip':>5} {'Err':>4} {'TG(s)':>7}  {'Kết quả'}")
    print("-" * 86)

    for r in results:
        print(
            f"{r.layer.key:<9} "
            f"{r.layer.class_name:<18} "
            f"{r.passed:>5} "
            f"{r.failed:>5} "
            f"{r.skipped:>5} "
            f"{r.errors:>4} "
            f"{r.duration:>7.2f}  "
            f"{r.status}"
        )

    total_pass = sum(r.passed for r in results)
    total_fail = sum(r.failed for r in results)
    total_skip = sum(r.skipped for r in results)
    total_err = sum(r.errors for r in results)
    total_time = sum(r.duration for r in results)
    passed_layers = sum(1 for r in results if r.status == "PASS")
    any_failure = any(r.status == "FAIL" for r in results)
    total_ran = total_pass + total_fail + total_err

    if any_failure:
        overall_status = "KHÔNG ĐẠT (FAIL)"
        final_code = 1
    elif total_ran == 0 and total_skip == 0:
        overall_status = "KHÔNG CÓ TEST NÀO KHỚP"
        final_code = 5
    else:
        overall_status = "ĐẠT (PASS)"
        final_code = 0

    print("-" * 86)
    print(
        f"KẾT QUẢ TỔNG QUÁT: {overall_status} | "
        f"Tầng đạt: {passed_layers}/{len(results)} | "
        f"Test: {total_pass} passed, {total_fail} failed, {total_skip} skipped, {total_err} error | "
        f"Tổng TG: {total_time:.2f}s"
    )
    print("=" * 86)
    return final_code


def _resolve_password(password_arg: str | None, prompt: str) -> str:
    """Trả về mật khẩu truyền qua CLI nếu có, ngược lại nhắc người dùng nhập ẩn qua getpass."""
    if password_arg is not None:
        return password_arg
    return getpass.getpass(prompt)


def run_demo_create(args: argparse.Namespace) -> int:
    """Chế độ demo: tạo cặp file volume MyFS mới theo tham số dòng lệnh."""
    pw = _resolve_password(args.password, "Nhập mật khẩu volume mới: ")
    kdf: KdfParams = DEFAULT_PBKDF2 if args.kdf == "pbkdf2" else DEFAULT_ARGON2ID
    if args.fast:
        kdf = KdfParams(C.KDF_PBKDF2, 1000)

    create_volume(args.dri, args.usb, pw, kdf=kdf)
    print("[OK] Đã tạo volume:")
    print(f"  DRI: {args.dri} ({os.path.getsize(args.dri)} byte)")
    print(f"  USB: {args.usb} ({os.path.getsize(args.usb)} byte)")
    return 0


def run_demo_open(args: argparse.Namespace) -> int:
    """Chế độ demo: mở volume, kiểm tra chéo DRI-USB và in thông tin tổng quan."""
    pw = _resolve_password(args.password, "Nhập mật khẩu volume: ")
    vol = open_volume(args.dri, args.usb, pw, verify_machine=args.verify_machine)
    try:
        items = list_files(vol)
        print("[OK] Mở volume thành công!")
        print(f"  Volume ID     : {vol.header.volume_id.hex()}")
        print(f"  KDF ID        : {vol.header.kdf_id} (param1={vol.header.kdf_param1})")
        print(f"  Số file dùng  : {len(items)} / {C.MAX_FILES}")
        for item in items:
            print(
                f"    - [{item['index']}] {item['file_name']} "
                f"({item['original_size']} byte, mode={item['protection_mode']})"
            )
    finally:
        vol.close()
    return 0


def run_corrupt_header(args: argparse.Namespace) -> int:
    """Chế độ test lỗi: ghi đè magic ở header chính DRI để kiểm chứng tự phục hồi từ bản sao."""
    with open(args.dri, "r+b") as f:
        f.seek(0)
        f.write(b"XXXX")
    print(f"[TEST] Đã ghi đè magic ở header chính của {args.dri} thành b'XXXX'.")
    print("       Hãy chạy lại '--mode demo-open' để kiểm tra tự phục hồi từ bản sao header.")
    return 0


def run_corrupt_table(args: argparse.Namespace) -> int:
    """Chế độ test lỗi: làm lệch bảng công khai DRI để kiểm chứng quy tắc 'USB thắng'."""
    fake_entries = [PublicEntry() for _ in range(C.MAX_FILES)]
    fake_entries[0] = PublicEntry(state=1, data_offset=0, stored_size=9999)
    fake_table = pack_public_table(fake_entries)
    with open(args.dri, "r+b") as f:
        f.seek(C.PUBLIC_TABLE_OFFSET)
        f.write(fake_table)
    print(f"[TEST] Đã làm lệch bảng công khai trong {args.dri}.")
    print("       Hãy chạy lại '--mode demo-open' để kiểm tra USB tự sửa lại bảng DRI.")
    return 0


def run_interactive_menu() -> int:
    """Hiển thị menu tương tác cho phép chạy các tầng test hoặc thử nghiệm tạo/mở/phá lỗi volume."""
    while True:
        print("\n=== MYFS TEST INTERACTIVE ===")
        print("1. Chạy TẤT CẢ các tầng (kèm báo cáo từng tầng & tổng quát)")
        print("2. Chọn một hoặc nhiều tầng (crypto / structs / volume / ops / deletion / cli)")
        print("3. Tạo volume kiểm thử (create_volume)")
        print("4. Mở volume & kiểm tra chéo (open_volume)")
        print("5. Phá thử header chính DRI để test tự phục hồi")
        print("6. Làm lệch bảng công khai DRI để test 'USB thắng'")
        print("0. Thoát")
        choice = input("Chọn chức năng [0-6]: ").strip()

        if choice == "0":
            return 0
        if choice == "1":
            run_layers(["all"])
        elif choice == "2":
            raw = input("Nhập các tầng cách nhau bởi dấu cách (vd: deletion cli): ").strip().lower()
            parts = raw.split()
            if not parts or any(p not in LAYER_BY_KEY for p in parts):
                print(f"Tầng không hợp lệ. Các tầng hợp lệ: {', '.join(LAYER_BY_KEY)}")
                continue
            kw = input("Lọc theo tên test (-k, bỏ trống nếu chạy hết): ").strip() or None
            run_layers(parts, keyword=kw)
        elif choice in {"3", "4", "5", "6"}:
            dri = input(f"Đường dẫn DRI [{C.DEFAULT_DRI_NAME}]: ").strip() or C.DEFAULT_DRI_NAME
            usb = input(f"Đường dẫn USB [{C.DEFAULT_USB_NAME}]: ").strip() or C.DEFAULT_USB_NAME
            ns = argparse.Namespace(
                dri=dri,
                usb=usb,
                password=None,
                kdf="pbkdf2",
                fast=False,
                verify_machine=False,
            )
            try:
                if choice == "3":
                    run_demo_create(ns)
                elif choice == "4":
                    run_demo_open(ns)
                elif choice == "5":
                    run_corrupt_header(ns)
                elif choice == "6":
                    run_corrupt_table(ns)
            except (MyFSError, ValueError, OSError) as exc:
                print(f"[LỖI] {exc}")
        else:
            print("Lựa chọn không hợp lệ.")


def _build_parser() -> argparse.ArgumentParser:
    """Xây dựng bộ phân tích tham số dòng lệnh cho trình chạy kiểm thử hợp nhất."""
    epilog = """
MENU LỰA CHỌN NHANH & VÍ DỤ:
  Các tầng (--suite):
    all      : Chạy toàn bộ 6 tầng (69 test) rồi in báo cáo từng tầng & tổng quát
    crypto   : Tầng 1 - Mật mã (9 test)
    structs  : Tầng 2 - Cấu trúc nhị phân DRI & USB (9 test)
    volume   : Tầng 3 - Tạo/mở volume, mật khẩu, tự phục hồi DRI-USB (10 test)
    ops      : Tầng 4 - Import, Export, Đặt/đổi mật khẩu file (7 test)
    deletion : Tầng 5 - Xóa thường, xóa vĩnh viễn & Phục hồi (23 test)
    cli      : Tầng 6 - Liệt kê file & Giao diện CLI (11 test)

  Ví dụ lệnh:
    python tests/test_interactive.py -help
    python tests/test_interactive.py --suite all
    python tests/test_interactive.py --suite all -q
    python tests/test_interactive.py --suite deletion
    python tests/test_interactive.py --suite ops deletion cli
    python tests/test_interactive.py --suite all -k wrong_password
    python tests/test_interactive.py --list-tests
    python tests/test_interactive.py --interactive
    python tests/test_interactive.py --mode demo-create --dri demo.dri --usb demo.usb
    python tests/test_interactive.py --mode demo-open --dri demo.dri --usb demo.usb
"""
    parser = argparse.ArgumentParser(
        prog="test_interactive.py",
        description="Bộ kiểm thử hợp nhất MyFS - chạy theo từng tầng hoặc tất cả các tầng.",
        epilog=epilog,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--suite",
        nargs="+",
        choices=["all", *LAYER_BY_KEY.keys()],
        default=["all"],
        help="chọn 1 hay nhiều tầng cần chạy (mặc định: all)",
    )
    parser.add_argument("-k", "--keyword", default=None, help="lọc tên test theo từ khóa pytest")
    parser.add_argument("-q", "--quiet", action="store_true", help="thu gọn log pytest, giữ bảng tổng hợp")
    parser.add_argument("--list-tests", action="store_true", help="liệt kê danh sách test từng tầng")
    parser.add_argument(
        "--interactive",
        action="store_true",
        help="mở menu tương tác để chọn tầng hoặc kiểm thử thủ công",
    )
    parser.add_argument(
        "--mode",
        choices=["pytest", "demo-create", "demo-open", "corrupt-header", "corrupt-table"],
        default="pytest",
        help="chế độ chạy (mặc định: pytest)",
    )
    parser.add_argument("--dri", default=C.DEFAULT_DRI_NAME, help="đường dẫn file MyFS.DRI")
    parser.add_argument("--usb", default=C.DEFAULT_USB_NAME, help="đường dẫn file MyFS.USB")
    parser.add_argument("--password", default=None, help="mật khẩu test (bỏ trống sẽ hỏi qua getpass)")
    parser.add_argument("--kdf", choices=["pbkdf2", "argon2"], default="pbkdf2", help="thuật toán KDF")
    parser.add_argument("--fast", action="store_true", help="dùng KDF nhẹ 1000 vòng khi demo nhanh")
    parser.add_argument(
        "--verify-machine",
        action="store_true",
        help="bật kiểm tra đúng máy tạo volume khi chạy demo-open",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """Điểm vào chính của test_interactive.py: điều phối chạy pytest theo tầng, menu hoặc demo."""
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    # Hỗ trợ cả dạng -help (1 dấu gạch) ngoài -h và --help
    normalized_argv = ["--help" if arg == "-help" else arg for arg in raw_argv]
    args = _build_parser().parse_args(normalized_argv)
    try:
        if args.interactive:
            return run_interactive_menu()
        if args.mode == "pytest":
            return run_layers(
                suites=args.suite,
                keyword=args.keyword,
                quiet=args.quiet,
                collect_only=args.list_tests,
            )
        if args.mode == "demo-create":
            return run_demo_create(args)
        if args.mode == "demo-open":
            return run_demo_open(args)
        if args.mode == "corrupt-header":
            return run_corrupt_header(args)
        if args.mode == "corrupt-table":
            return run_corrupt_table(args)
        return 1
    except (MyFSError, ValueError, OSError) as exc:
        print(f"Lỗi: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
