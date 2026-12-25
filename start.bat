@echo off
setlocal EnableExtensions DisableDelayedExpansion
chcp 65001 >nul
set "PYTHONUTF8=1"
set "PYTHONIOENCODING=utf-8"

set "SCRIPT_DIR=%~dp0"
if "%SCRIPT_DIR:~-1%"=="\" set "SCRIPT_DIR=%SCRIPT_DIR:~0,-1%"
pushd "%SCRIPT_DIR%\" >nul 2>&1

title Proxy Test Araci v4.0

set "HAS_ARGS=0"
if not "%~1"=="" set "HAS_ARGS=1"
set "EXIT_CODE=0"

echo ============================================================
echo   PROXY TEST ARACI v4.0 - Baslatici
echo ============================================================
echo.

REM --- 1) Betigi bul (once v4, yoksa proxy_tester.py) ---
set "SCRIPT_NAME="
if exist "%SCRIPT_DIR%\proxy_checker_v4.py" set "SCRIPT_NAME=proxy_checker_v4.py"
if not defined SCRIPT_NAME if exist "%SCRIPT_DIR%\proxy_tester.py" set "SCRIPT_NAME=proxy_tester.py"

if not defined SCRIPT_NAME goto :no_script
set "SCRIPT_PATH=%SCRIPT_DIR%\%SCRIPT_NAME%"
echo [OK] Betik bulundu: "%SCRIPT_NAME%"

REM --- 2) Python yorumlayicisini bul (.venv -> py -3 -> python) ---
set "PY_EXE="
set "PY_ARG="

if not exist "%SCRIPT_DIR%\.venv\Scripts\python.exe" goto :check_sys_py
"%SCRIPT_DIR%\.venv\Scripts\python.exe" -c "import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)" >nul 2>&1
if not "%ERRORLEVEL%"=="0" goto :venv_broken
set "PY_EXE=%SCRIPT_DIR%\.venv\Scripts\python.exe"
echo [OK] Ortam: ".venv"
goto :check_deps

:venv_broken
echo [UYARI] Mevcut .venv bozuk veya Python 3.9+ degil. Sistem Python aranacak.

:check_sys_py
where py >nul 2>&1
if not "%ERRORLEVEL%"=="0" goto :check_plain_python
py -3 -c "import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)" >nul 2>&1
if not "%ERRORLEVEL%"=="0" goto :check_plain_python
set "PY_EXE=py"
set "PY_ARG=-3"
echo [OK] Ortam: Sistem (py -3)
goto :check_venv_offer

:check_plain_python
where python >nul 2>&1
if not "%ERRORLEVEL%"=="0" goto :no_python
python -c "import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)" >nul 2>&1
if not "%ERRORLEVEL%"=="0" goto :no_python
set "PY_EXE=python"
echo [OK] Ortam: Sistem (python)
goto :check_venv_offer

:no_python
echo [HATA] Gecerli Python 3.9+ bulunamadi.
echo        Microsoft Store kisayolu yerine python.org uzerinden kurulum yapin
echo        ve "Add Python to PATH" secenegini isaretleyin.
set "EXIT_CODE=1"
goto :done

:no_script
echo [HATA] proxy_checker_v4.py veya proxy_tester.py bulunamadi.
echo        Klasor: "%SCRIPT_DIR%"
set "EXIT_CODE=1"
goto :done

:check_venv_offer
if "%HAS_ARGS%"=="1" goto :check_deps
echo.
echo [BILGI] Bu klasorde .venv bulunamadi.
choice /c EH /n /m ".venv olusturup kutuphaneleri simdi kurmak ister misiniz? [E/H]: "
if not "%ERRORLEVEL%"=="1" goto :check_deps

echo.
echo [BILGI] .venv olusturuluyor...
"%PY_EXE%" %PY_ARG% -m venv "%SCRIPT_DIR%\.venv"
if not "%ERRORLEVEL%"=="0" goto :venv_create_fail
set "PY_EXE=%SCRIPT_DIR%\.venv\Scripts\python.exe"
set "PY_ARG="
echo [OK] .venv olusturuldu.
goto :install_deps

:venv_create_fail
echo [HATA] .venv olusturulamadi. Sistem Python ile devam edilmeye calisilacak.
goto :check_deps

:check_deps
"%PY_EXE%" %PY_ARG% -c "import requests, rich" >nul 2>&1
if not "%ERRORLEVEL%"=="0" goto :missing_core

"%PY_EXE%" %PY_ARG% -c "import socks" >nul 2>&1
if not "%ERRORLEVEL%"=="0" goto :missing_socks

echo [OK] Tum kutuphaneler hazir (requests, rich, PySocks).
goto :run

:missing_core
echo [UYARI] Zorunlu kutuphaneler eksik (requests / rich).
if "%HAS_ARGS%"=="1" goto :missing_core_exit
choice /c EH /n /m "Simdi internetten kurulsun mu? [E/H]: "
if not "%ERRORLEVEL%"=="1" goto :missing_core_exit
goto :install_deps

:missing_core_exit
echo [HATA] Kurulum gerekli: "%PY_EXE%" %PY_ARG% -m pip install "requests[socks]" rich
set "EXIT_CODE=1"
goto :done

:missing_socks
echo [UYARI] PySocks kurulu degil (SOCKS4/SOCKS5 destegi pasif kalacak).
if "%HAS_ARGS%"=="1" goto :run
choice /c EH /n /m "PySocks simdi kurulsun mu? (H = HTTP/HTTPS devam et) [E/H]: "
if not "%ERRORLEVEL%"=="1" goto :run
goto :install_deps

:install_deps
echo [BILGI] Kutuphaneler kuruluyor: requests[socks], rich...
"%PY_EXE%" %PY_ARG% -m pip install --upgrade pip >nul 2>&1
"%PY_EXE%" %PY_ARG% -m pip install "requests[socks]" rich
if not "%ERRORLEVEL%"=="0" goto :install_fail
echo [OK] Kurulum tamamlandi.
"%PY_EXE%" %PY_ARG% -c "import requests, rich" >nul 2>&1
if not "%ERRORLEVEL%"=="0" goto :missing_core_exit
goto :run

:install_fail
echo [HATA] Kurulum basarisiz oldu. Internet baglantinizi kontrol edin.
echo        Manuel kurulum: "%PY_EXE%" %PY_ARG% -m pip install "requests[socks]" rich
set "EXIT_CODE=1"
goto :done

:run
echo.
if "%SCRIPT_NAME%"=="proxy_tester.py" echo [UYARI] proxy_checker_v4.py bulunamadi; proxy_tester.py calistiriliyor.
echo [BILGI] Baslatiliyor...
echo.
"%PY_EXE%" %PY_ARG% "%SCRIPT_PATH%" %*
set "EXIT_CODE=%ERRORLEVEL%"
echo.
echo [BILGI] Cikis kodu: %EXIT_CODE%

:done
popd >nul 2>&1
if "%HAS_ARGS%"=="0" (
    echo.
    pause
)
exit /b %EXIT_CODE%
