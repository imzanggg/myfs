"""Hằng số của định dạng MyFS.

Mọi con số ở đây lấy từ tài liệu thiết kế (mục 3 và 4). Nếu đổi bố cục
thì phải sửa tài liệu thiết kế cho khớp.
"""

# --- Nhận dạng ---------------------------------------------------------
MAGIC_DRI = b"MYFS"      # đầu file MyFS.DRI
MAGIC_USB = b"MYFU"      # đầu file USB
VERSION = 1

DEFAULT_DRI_NAME = "MyFS.DRI"
DEFAULT_USB_NAME = "MyFS.USB"

# --- Giới hạn theo đề --------------------------------------------------
MAX_FILES = 127
MAX_FILE_SIZE = 1000 * 1024 * 1024        # 1000MB: lớn hơn thì từ chối
IMPORTANT_FILE_LIMIT = 100 * 1024 * 1024  # > 100MB: không quan trọng, dùng chế độ 0
MAX_NAME_BYTES = 255                      # tên file, UTF-8
MAX_PATH_BYTES = 511                      # đường dẫn gốc, UTF-8

# --- Kích thước các cấu trúc (byte) -------------------------------------
HEADER_SIZE = 512
PUBLIC_ENTRY_SIZE = 32
FULL_ENTRY_SIZE = 1024
PUBLIC_TABLE_SIZE = 4096                  # 127 * 32 = 4064, đệm thành 4096

# --- Bố cục file DRI -----------------------------------------------------
PUBLIC_TABLE_OFFSET = 512
BACKUP_HEADER_OFFSET = 4608
BACKUP_TABLE_OFFSET = 5120
DATA_REGION_OFFSET = 9216
BLOCK_ALIGN = 512                         # mỗi khối dữ liệu căn theo 512 byte

# --- Bố cục file USB -----------------------------------------------------
USB_MAGIC_SIZE = 4
USB_IV_SIZE = 16
USB_INNER_HEADER_SIZE = 80                # volume_id 16 + machine_id_hash 32 + header_hash 32
GCM_TAG_SIZE = 16
USB_PLAIN_SIZE = USB_INNER_HEADER_SIZE + MAX_FILES * FULL_ENTRY_SIZE   # 130128
USB_TOTAL_SIZE = USB_MAGIC_SIZE + USB_IV_SIZE + USB_PLAIN_SIZE + GCM_TAG_SIZE  # 130164

# --- Chuỗi định dạng struct (little-endian, không tự chèn đệm) ----------
HEADER_FMT = "<4sHH16sQQB3xIII16s32sQQ392x"                     # 512 byte
PUBLIC_ENTRY_FMT = "<B7xQQ8x"                                    # 32 byte
# Ba trường thời gian dùng 'q' (có dấu) để biểu diễn được cả mốc trước 1970.
FULL_ENTRY_FMT = "<BB2xIQQQqqq16s16s32s32s256s512s104x"          # 1024 byte
USB_INNER_HEADER_FMT = "<16s32s32s"                              # 80 byte

# --- Trạng thái mục file --------------------------------------------------
STATE_EMPTY = 0
STATE_USED = 1
STATE_DELETED = 2

# --- Chế độ bảo vệ ---------------------------------------------------------
MODE_PLAIN = 0       # không mã hóa (file > 100MB)
MODE_VOLUME_KEY = 1  # mã hóa bằng khóa volume
MODE_FILE_KEY = 2    # mã hóa bằng mật khẩu riêng của file

# --- KDF ---------------------------------------------------------------------
KDF_PBKDF2 = 1       # PBKDF2-HMAC-SHA256
KDF_ARGON2ID = 2

# --- Mật mã --------------------------------------------------------------------
KEY_SIZE = 32        # AES-256
SALT_SIZE = 16
IV_SIZE = 16         # trường IV 16 byte, GCM chỉ dùng 12 byte đầu
GCM_NONCE_SIZE = 12
MAX_PADDING = 4095   # đệm ngẫu nhiên 0..4095 byte trước khi mã hóa
LABEL_ENC = b"MyFS-enc"
LABEL_VERIFY = b"MyFS-verify"
