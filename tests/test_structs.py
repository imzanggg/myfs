import struct

import pytest

from myfs import constants as C
from myfs.errors import FormatError, LimitError
from myfs.structs import (
    FullEntry, Header, PublicEntry, UsbInner,
    align_up, pack_public_table, pack_usb_plain, unpack_public_table, unpack_usb_plain,
)


def test_struct_sizes():
    assert struct.calcsize(C.HEADER_FMT) == 512
    assert struct.calcsize(C.PUBLIC_ENTRY_FMT) == 32
    assert struct.calcsize(C.FULL_ENTRY_FMT) == 1024
    assert struct.calcsize(C.USB_INNER_HEADER_FMT) == 80


def test_layout_numbers():
    assert C.USB_PLAIN_SIZE == 130128
    assert C.USB_TOTAL_SIZE == 130164
    assert C.DATA_REGION_OFFSET == 512 + 4096 + 512 + 4096


def test_header_roundtrip():
    h = Header(volume_id=bytes(range(16)), volume_salt=bytes(range(16, 32)),
               password_check=bytes(range(32)), kdf_id=1, kdf_param1=600_000)
    raw = h.pack()
    assert len(raw) == 512
    assert raw[:4] == b"MYFS"
    assert Header.unpack(raw) == h


def test_header_bad_magic():
    raw = bytearray(Header(bytes(16), bytes(16), bytes(32)).pack())
    raw[:4] = b"XXXX"
    with pytest.raises(FormatError):
        Header.unpack(bytes(raw))


def test_public_table_roundtrip():
    entries = [PublicEntry() for _ in range(C.MAX_FILES)]
    entries[3] = PublicEntry(C.STATE_USED, 1024, 777)
    raw = pack_public_table(entries)
    assert len(raw) == C.PUBLIC_TABLE_SIZE
    assert unpack_public_table(raw) == entries


def test_full_entry_roundtrip_vietnamese():
    e = FullEntry(
        state=C.STATE_USED, protection_mode=2, attributes=32,
        data_offset=512, stored_size=1234, original_size=1000,
        created_time=1_700_000_000_000_000_000, modified_time=-5, accessed_time=0,
        file_salt=bytes(range(16)), file_iv=bytes(range(16)), file_password_check=bytes(32),
        content_hash=bytes(range(32)),
        file_name="báo cáo đồ án.docx", original_path="D:\\Học tập\\An toàn thông tin\\",
    )
    raw = e.pack()
    assert len(raw) == 1024
    assert FullEntry.unpack(raw) == e


def test_full_entry_name_too_long():
    with pytest.raises(LimitError):
        FullEntry(file_name="a" * 256).pack()
    with pytest.raises(LimitError):
        FullEntry(original_path="a" * 512).pack()


def test_usb_plain_roundtrip():
    inner = UsbInner(volume_id=bytes(range(16)))
    entries = [FullEntry() for _ in range(C.MAX_FILES)]
    entries[0] = FullEntry(state=C.STATE_USED, file_name="a.txt")
    raw = pack_usb_plain(inner, entries)
    assert len(raw) == C.USB_PLAIN_SIZE
    inner2, entries2 = unpack_usb_plain(raw)
    assert inner2 == inner and entries2 == entries


def test_align_up():
    assert align_up(0) == 0
    assert align_up(1) == 512
    assert align_up(512) == 512
    assert align_up(513) == 1024
