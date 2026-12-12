"""Hằng số quy định định dạng nhị phân và giới hạn của hệ tập tin MyFS.

Mọi kích thước, offset và chuỗi định dạng struct được lấy từ tài liệu thiết kế
(mục 3 và 4). Nếu thay đổi bố cục tại đây thì cần đồng bộ lại tài liệu thiết kế.
"""

# --- Nhận dạng định dạng & tên file mặc định ------------------------------
MAGIC_DRI = b"MYFS"      # 4 byte nhận dạng ở đầu file MyFS.DRI
MAGIC_USB = b"MYFU"      # 4 byte nhận dạng ở đầu file MyFS.USB
VERSION = 1

DEFAULT_DRI_NAME = "MyFS.DRI"
DEFAULT_USB_NAME = "MyFS.USB"

# --- Giới hạn dung lượng & số lượng theo thiết kế -------------------------
MAX_FILES = 127
MAX_FILE_SIZE = 1000 * 1024 * 1024        # 1000 MB: lớn hơn thì từ chối import
IMPORTANT_FILE_LIMIT = 100 * 1024 * 1024  # > 100 MB: tự động dùng chế độ 0 (không mã hóa)
MAX_NAME_BYTES = 255                      # Độ dài tối đa của tên file (UTF-8)
MAX_PATH_BYTES = 511                      # Độ dài tối đa của đường dẫn thư mục gốc (UTF-8)

# --- Kích thước các cấu trúc nhị phân (đơn vị: byte) ----------------------
HEADER_SIZE = 512
PUBLIC_ENTRY_SIZE = 32
FULL_ENTRY_SIZE = 1024
PUBLIC_TABLE_SIZE = 4096                  # 127 * 32 = 4064 byte, đệm 0 lên thành 4096 byte

# --- Bố cục các vùng trong file DRI ---------------------------------------
PUBLIC_TABLE_OFFSET = 512                 # Ngay sau Header chính (512 byte)
BACKUP_HEADER_OFFSET = 4608               # 512 + 4096: vị trí bản sao Header
BACKUP_TABLE_OFFSET = 5120                # 4608 + 512: vị trí bản sao bảng công khai
DATA_REGION_OFFSET = 9216                 # 5120 + 4096: nơi bắt đầu vùng dữ liệu file
BLOCK_ALIGN = 512                         # Mỗi khối dữ liệu căn biên theo bội số 512 byte

# --- Bố cục file USB ------------------------------------------------------
USB_MAGIC_SIZE = 4
USB_IV_SIZE = 16
USB_INNER_HEADER_SIZE = 80                # volume_id (16) + machine_id_hash (32) + header_hash (32)
GCM_TAG_SIZE = 16
USB_PLAIN_SIZE = USB_INNER_HEADER_SIZE + MAX_FILES * FULL_ENTRY_SIZE   # 130128 byte
USB_TOTAL_SIZE = USB_MAGIC_SIZE + USB_IV_SIZE + USB_PLAIN_SIZE + GCM_TAG_SIZE  # 130164 byte

# --- Chuỗi định dạng struct (little-endian '<', không tự chèn đệm) --------
HEADER_FMT = "<4sHH16sQQB3xIII16s32sQQ392x"                     # Tổng 512 byte
PUBLIC_ENTRY_FMT = "<B7xQQ8x"                                    # Tổng 32 byte
# Ba trường thời gian dùng 'q' (int64 có dấu) để hỗ trợ cả mốc thời gian trước 1970.
FULL_ENTRY_FMT = "<BB2xIQQQqqq16s16s32s32s256s512s104x"          # Tổng 1024 byte
USB_INNER_HEADER_FMT = "<16s32s32s"                              # Tổng 80 byte

# --- Trạng thái của một mục tập tin ---------------------------------------
STATE_EMPTY = 0      # Mục trống, có thể dùng cho lần import mới
STATE_USED = 1       # Tập tin đang hoạt động bình thường
STATE_DELETED = 2    # Đã xóa thường (vẫn còn dữ liệu để phục hồi)

# --- Chế độ bảo vệ tập tin ------------------------------------------------
MODE_PLAIN = 0       # Không mã hóa (dùng cho file > 100MB hoặc người dùng chọn)
MODE_VOLUME_KEY = 1  # Mã hóa bằng khóa chung của volume
MODE_FILE_KEY = 2    # Mã hóa bằng mật khẩu riêng của từng tập tin

# --- Thuật toán dẫn xuất khóa (KDF) ---------------------------------------
KDF_PBKDF2 = 1       # PBKDF2-HMAC-SHA256
KDF_ARGON2ID = 2     # Argon2id (tùy chọn qua argon2-cffi)

# --- Thông số mật mã ------------------------------------------------------
KEY_SIZE = 32        # Khóa AES-256 (32 byte)
SALT_SIZE = 16       # Salt ngẫu nhiên (16 byte)
IV_SIZE = 16         # Trường IV lưu 16 byte (AES-GCM dùng 12 byte nonce đầu)
GCM_NONCE_SIZE = 12  # Độ dài nonce chuẩn của AES-GCM
MAX_PADDING = 4095   # Độ dài đệm ngẫu nhiên 0..4095 byte trước khi mã hóa
LABEL_ENC = b"MyFS-enc"       # Nhãn phân tách miền để sinh khóa mã hóa
LABEL_VERIFY = b"MyFS-verify" # Nhãn phân tách miền để sinh giá trị kiểm tra mật khẩu
