# MyFS

Hệ tập tin thu nhỏ có mã hóa, nằm trong file `MyFS.DRI` (cloud disk) kèm một file metadata mã hóa trên removable disk (file USB). Đồ án môn ATTT&PHDL.

Trạng thái hiện tại: **khung ban đầu**. Đã có hằng số, tầng mật mã, tầng đọc/ghi cấu trúc nhị phân và test. Các hàm tạo/mở volume và các thao tác file còn để `NotImplementedError`.

## Cấu trúc thư mục

```
src/myfs/
  constants.py     hằng số và chuỗi định dạng struct (khớp tài liệu thiết kế)
  errors.py        các lỗi riêng
  crypto_layer.py  KDF, AES-256-GCM, đệm ngẫu nhiên, SHA-256        (đã có, có test)
  structs.py       đọc/ghi header, mục công khai, mục đầy đủ, USB   (đã có, có test)
  volume.py        tạo/mở volume                                     (TODO)
  operations.py    list / import / export / đặt mật khẩu file        (TODO)
  cli.py           giao diện dòng lệnh                                (khung)
tests/             test bằng pytest
```

## Thiết lập môi trường

Cần Python 3.10 trở lên (khuyến nghị 3.11 hoặc 3.12) và Git.

### Windows (PowerShell)

```powershell
py -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python -m pytest
```

Nếu PowerShell chặn việc kích hoạt venv, chạy một lần trong cửa sổ đó: `Set-ExecutionPolicy -Scope Process Bypass`

### Linux / WSL

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m pytest
```

### Chạy thử

```bash
python -m pip install -e .      # một lần, để lệnh `python -m myfs` chạy ở bất kỳ thư mục nào
python -m myfs --help
```

## Quy ước làm việc nhóm

- Nhánh `main` luôn phải qua test. Mỗi người làm trên nhánh riêng (ví dụ `feature/crypto`, `feature/import-export`) rồi tạo pull request.
- GitHub Actions tự chạy test trên cả Windows và Linux mỗi lần push.
- Không commit file `*.DRI`, `*.USB` (đã có trong `.gitignore`) và không commit mật khẩu.
- Mật khẩu luôn đọc bằng `getpass`, không nhận qua tham số dòng lệnh.
- Mọi hàm có chú thích rõ ràng (đề bắt buộc). Chỗ nào giản lược so với thiết kế thì ghi chú `GIẢN LƯỢC:` ngay tại đó.

## Đẩy lên GitHub lần đầu

Tạo repo trống trên GitHub (không tick README/.gitignore), rồi:

```bash
git init
git add .
git commit -m "Khung ban đầu: hằng số, tầng mật mã, cấu trúc nhị phân, test"
git branch -M main
git remote add origin https://github.com/<TEN-TAI-KHOAN>/<TEN-REPO>.git
git push -u origin main
```

## Ghi chú về định dạng

- Số nguyên little-endian; chuỗi UTF-8; vùng dự phòng luôn là 0.
- Ba trường thời gian trong mục đầy đủ là số nguyên **có dấu** 8 byte (`q`), đơn vị nano giây từ Unix epoch.
- KDF mặc định: PBKDF2-HMAC-SHA256 600.000 vòng. Có hỗ trợ Argon2id.
