# MyFS

Hệ tập tin thu nhỏ có mã hóa, lưu trữ dữ liệu trong file `MyFS.DRI` (Cloud Disk) kèm một file metadata nhạy cảm được mã hóa bằng AES-256-GCM trên Removable Disk (`MyFS.USB`). Đồ án môn **An toàn thông tin & Phục hồi dữ liệu (ATTT&PHDL)**.

Trạng thái hiện tại: **đã hoàn thiện** thiết kế Phần A và hiện thực đầy đủ **7/10 chức năng (B/1 – B/7)** cùng nền tảng **B/9**, vượt qua **69/69 test case** trên 6 tầng kiểm thử.

## Cấu trúc thư mục

```text
src/myfs/
  __init__.py          thông tin phiên bản gói myfs
  __main__.py          điểm khởi chạy cho `python -m myfs`
  constants.py         hằng số và chuỗi định dạng struct (khớp tài liệu thiết kế)
  errors.py            các ngoại lệ riêng (FormatError, WrongPasswordError, IntegrityError, LimitError)
  crypto_layer.py      KDF (PBKDF2 / Argon2id), HMAC, AES-256-GCM, đệm ngẫu nhiên, SHA-256
  structs.py           đóng/mở gói nhị phân Header, PublicEntry, FullEntry, UsbInner
  volume.py            tạo/mở volume tách DRI–USB, kiểm tra chéo, tự phục hồi, nhận diện máy
  operations.py        list_files, import_file, export_file, set_file_password
  deletion.py          delete_file, list_deleted_files, permanent_delete_file, recover_file
  cli.py               giao diện dòng lệnh (create, list, import, export, set-password, delete, recover)
tests/
  test_interactive.py  bộ kiểm thử hợp nhất 6 tầng (69 test) + chế độ chạy theo tham số & tương tác
pyproject.toml         cấu hình gói Python và pytest
requirements.txt       danh sách thư viện phụ thuộc (cryptography, argon2-cffi, pytest)
run.bat                script chạy nhanh trên Windows (tự tạo .venv, cài thư viện và chạy lệnh/test)
```

## Chạy nhanh trên Windows (bằng `run.bat`)

Không cần cài đặt thủ công, chỉ cần có Python `>= 3.10`. Mở terminal tại thư mục gốc dự án:

**Trong PowerShell** (cần `.\` ở đầu):

```powershell
.\run.bat                 # tự tạo .venv (lần đầu), cài thư viện và hiện hướng dẫn CLI
.\run.bat test            # chạy toàn bộ 69 test case qua pytest
.\run.bat create --dri "<CLOUD_DIR>\MyFS.DRI" --usb "<USB_DRIVE>\MyFS.USB"
.\run.bat list   --dri "<CLOUD_DIR>\MyFS.DRI" --usb "<USB_DRIVE>\MyFS.USB"
```

*(Nếu dùng **Command Prompt / CMD** thì bỏ `.\` và gõ trực tiếp `run.bat`, `run.bat test`.)*

## Thiết lập môi trường thủ công

Cần Python **3.10 trở lên** (khuyến nghị 3.11 hoặc 3.12).

### Windows (PowerShell)

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python -m pip install -e .
python -m pytest
```

Nếu PowerShell chặn việc kích hoạt venv, chạy một lần trong cửa sổ đó: `Set-ExecutionPolicy -Scope Process Bypass`

### Linux / WSL

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m pip install -e .
python -m pytest
```

## Kiểm thử theo tầng (`tests/test_interactive.py`)

Bộ test gồm 6 tầng (`crypto`, `structs`, `volume`, `ops`, `deletion`, `cli`) với tổng cộng **69 test case**:

```bash
python tests/test_interactive.py -help                 # xem menu tham số đầy đủ
python tests/test_interactive.py --suite all -q        # chạy cả 6 tầng và in bảng tổng hợp
python tests/test_interactive.py --suite volume ops    # chỉ chạy các tầng được chọn
python tests/test_interactive.py --interactive         # mở menu tương tác / mô phỏng hỏng header
```

## Các lệnh CLI chính (`python -m myfs`)

```bash
python -m myfs --help
python -m myfs create --dri MyFS.DRI --usb MyFS.USB
python -m myfs import --dri MyFS.DRI --usb MyFS.USB --mode 2 secret.pdf
python -m myfs list   --dri MyFS.DRI --usb MyFS.USB
python -m myfs list   --dri MyFS.DRI --usb MyFS.USB --deleted
python -m myfs export --dri MyFS.DRI --usb MyFS.USB 0 --dest ./out
python -m myfs export --dri MyFS.DRI --usb MyFS.USB 0 --restore-path
python -m myfs set-password --dri MyFS.DRI --usb MyFS.USB 0
python -m myfs delete --dri MyFS.DRI --usb MyFS.USB 0
python -m myfs delete --dri MyFS.DRI --usb MyFS.USB 0 --permanent
python -m myfs recover --dri MyFS.DRI --usb MyFS.USB 0
```

## Quy ước làm việc nhóm

- Không commit file `*.DRI`, `*.USB` (đã có trong `.gitignore`) và không commit mật khẩu.
- Mật khẩu luôn đọc bằng `getpass`, không nhận qua tham số dòng lệnh.
- Mọi hàm có chú thích rõ ràng (đề bắt buộc). Chỗ nào giản lược so với thiết kế thì ghi chú `GIẢN LƯỢC:` ngay tại đó.

## Ghi chú về định dạng

- Số nguyên `little-endian`; chuỗi `UTF-8` đệm `0`; vùng dự phòng luôn là `0`.
- Ba trường thời gian trong mục đầy đủ (`created_time`, `modified_time`, `accessed_time`) là số nguyên **có dấu** 8 byte (`q`), đơn vị nano giây từ Unix epoch.
- KDF mặc định: PBKDF2-HMAC-SHA256 `600.000` vòng. Có hỗ trợ Argon2id (`t=3, m=64 MiB, p=1`).
- Giới hạn volume: tối đa `127` tập tin, mỗi tập tin `<= 1000 MB`, tập tin `> 100 MB` dùng chế độ `0` (không mã hóa).