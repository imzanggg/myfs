@echo off
setlocal EnableExtensions
chcp 65001 >nul
cd /d "%~dp0"

rem ============================================================================
rem  run.bat - chạy MyFS chỉ bằng một lệnh, không cần cài đặt thủ công.
rem
rem  Cách dùng (trong thư mục dự án):
rem      run.bat                 hiện hướng dẫn các lệnh của chương trình
rem      run.bat list            chạy lệnh "list" của MyFS (mọi tham số được chuyển tiếp)
rem      run.bat test            chạy bộ test (pytest)
rem
rem  Script tự động:
rem      1. tìm Python 3.10 trở lên
rem      2. tạo môi trường ảo .venv nếu chưa có
rem      3. cài đặt/cập nhật thư viện khi requirements.txt thay đổi
rem      4. chạy chương trình
rem ============================================================================

set "PYTHONUTF8=1"
set "VENV_DIR=.venv"
set "VPY=%CD%\%VENV_DIR%\Scripts\python.exe"
set "STAMP=%VENV_DIR%\requirements.installed"

if not exist "requirements.txt" goto :no_requirements

rem --- Tìm Python: ưu tiên "py -3" (trình khởi chạy của Windows), sau đó "python" ---
set "PY="
py -3 --version >nul 2>&1
if not errorlevel 1 set "PY=py -3"
if defined PY goto :check_version
python --version >nul 2>&1
if not errorlevel 1 set "PY=python"
if not defined PY goto :no_python

:check_version
%PY% -c "import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)"
if errorlevel 1 goto :old_python

rem --- Tạo môi trường ảo (chỉ lần đầu) ---
if exist "%VPY%" goto :venv_ready
echo [1/2] Đang tạo môi trường ảo .venv, chỉ cần làm một lần ...
%PY% -m venv "%VENV_DIR%"
if errorlevel 1 goto :venv_fail
:venv_ready

rem --- Cài đặt thư viện nếu requirements.txt khác với lần cài trước ---
if not exist "%STAMP%" goto :install_deps
fc /b "requirements.txt" "%STAMP%" >nul 2>&1
if errorlevel 1 goto :install_deps
goto :deps_ready

:install_deps
echo [2/2] Đang cài đặt hoặc cập nhật thư viện theo requirements.txt ...
"%VPY%" -m pip install --disable-pip-version-check -q -r requirements.txt
if errorlevel 1 goto :pip_fail
copy /y "requirements.txt" "%STAMP%" >nul
:deps_ready

rem --- Chạy chương trình (mã nguồn nằm trong thư mục src) ---
set "PYTHONPATH=%CD%\src"

if /i "%~1"=="test" goto :run_tests
if "%~1"=="" goto :run_default

"%VPY%" -m myfs %*
set "RC=%errorlevel%"
goto :end

:run_default
"%VPY%" -m myfs --help
set "RC=%errorlevel%"
echo.
echo Ví dụ: run.bat list     hoặc     run.bat test
pause
goto :end

:run_tests
"%VPY%" -m pytest
set "RC=%errorlevel%"
goto :end

:end
endlocal & exit /b %RC%

rem ============================ Các thông báo lỗi ==============================
:no_requirements
echo.
echo [LỖI] Không thấy requirements.txt. Hãy chạy run.bat từ thư mục gốc của dự án.
pause
exit /b 1

:no_python
echo.
echo [LỖI] Không tìm thấy Python.
echo       Cài Python 3.11 trở lên tại https://www.python.org/downloads/
echo       và nhớ tick "Add python.exe to PATH", hoặc chạy: winget install Python.Python.3.12
echo       Sau đó mở lại cửa sổ này và chạy lại run.bat
pause
exit /b 1

:old_python
echo.
echo [LỖI] Python quá cũ. MyFS cần Python 3.10 trở lên, hãy cài bản mới hơn.
pause
exit /b 1

:venv_fail
echo.
echo [LỖI] Không tạo được môi trường ảo. Hãy thử xóa thư mục .venv rồi chạy lại.
pause
exit /b 1

:pip_fail
echo.
echo [LỖI] Cài thư viện thất bại. Kiểm tra kết nối mạng rồi chạy lại run.bat
pause
exit /b 1
