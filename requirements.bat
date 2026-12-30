@echo off
setlocal EnableExtensions EnableDelayedExpansion

REM ============================================================================
REM PromptShield - Cross-System Windows Setup & Launcher
REM Usage:
REM   requirements.bat              -> Setup/verify env + start server & open UI
REM   requirements.bat --setup-only -> Setup/verify env only (do not start app)
REM   requirements.bat --retrain    -> Force dataset rebuild & model retraining
REM ============================================================================

cd /d "%~dp0"

set "RUN_APP=1"
set "FORCE_RETRAIN=0"
for %%A in (%*) do (
    if /I "%%~A"=="--setup-only" set "RUN_APP=0"
    if /I "%%~A"=="--no-run" set "RUN_APP=0"
    if /I "%%~A"=="--run" set "RUN_APP=1"
    if /I "%%~A"=="--retrain" set "FORCE_RETRAIN=1"
)

echo ============================================================================
echo   PromptShield - Automated Environment ^& Dependency Setup
echo ============================================================================
echo.

REM 1. Locate Python 3.10+
set "PY_CMD="
where py >nul 2>&1
if %ERRORLEVEL%==0 (
    py -3 -c "import sys; assert sys.version_info >= (3, 10)" >nul 2>&1
    if !ERRORLEVEL!==0 set "PY_CMD=py -3"
)
if not defined PY_CMD (
    where python >nul 2>&1
    if %ERRORLEVEL%==0 (
        python -c "import sys; assert sys.version_info >= (3, 10)" >nul 2>&1
        if !ERRORLEVEL!==0 set "PY_CMD=python"
    )
)
if not defined PY_CMD (
    echo [ERROR] Python 3.10 or newer was not found on PATH.
    echo         Download Python from https://www.python.org/downloads/ and check "Add Python to PATH".
    pause
    exit /b 1
)

for /f "delims=" %%V in ('%PY_CMD% --version') do echo [OK] Found %%V

REM 2. Create (or recreate if moved) and activate virtual environment (venv)
if exist "venv\pyvenv.cfg" (
    findstr /I /C:"%~dp0venv" "venv\pyvenv.cfg" >nul 2>&1
    if !ERRORLEVEL! neq 0 (
        echo [..] Detected moved folder; refreshing .\venv for this location...
        rmdir /S /Q venv
    )
)

if not exist "venv\Scripts\python.exe" (
    echo [..] Creating virtual environment in .\venv ...
    %PY_CMD% -m venv venv
    if !ERRORLEVEL! neq 0 (
        echo [ERROR] Failed to create virtual environment.
        pause
        exit /b 1
    )
) else (
    echo [OK] Virtual environment .\venv ready.
)

call "venv\Scripts\activate.bat"
if %ERRORLEVEL% neq 0 (
    echo [ERROR] Could not activate .\venv\Scripts\activate.bat
    pause
    exit /b 1
)

REM 3. Install/verify all Python requirements (skip pip if already installed unless --reinstall)
set "FORCE_PIP=0"
for %%A in (%*) do (
    if /I "%%~A"=="--reinstall" set "FORCE_PIP=1"
)
if "%FORCE_PIP%"=="0" (
    python -c "import flask, sqlalchemy, argon2, sklearn, pandas, pyarrow, pypdf, PIL, pytesseract, dotenv, requests, pytest, reportlab" >nul 2>&1
    if !ERRORLEVEL!==0 (
        echo [OK] All Python requirements already installed in .\venv.
        goto :deps_done
    )
)

echo [..] Verifying/installing Python packages from requirements.txt...
python -m pip install --upgrade pip setuptools wheel
if %ERRORLEVEL% neq 0 (
    echo [ERROR] Failed to upgrade pip.
    pause
    exit /b 1
)

python -m pip install -r requirements.txt
if %ERRORLEVEL% neq 0 (
    echo [ERROR] Failed to install dependencies from requirements.txt.
    pause
    exit /b 1
)
echo [OK] All Python requirements installed.
:deps_done
echo.

REM 4. Ensure runtime directories exist
for %%D in (uploads results data\raw data\processed data\synthetic models\versions) do (
    if not exist "%%D" mkdir "%%D"
)

REM 5. Create .env from .env.example if not present
if exist ".env" (
    echo [OK] Existing .env preserved.
) else (
    if exist ".env.example" (
        copy /Y ".env.example" ".env" >nul
        echo [OK] Created .env from .env.example ^(edit .env to add GEMINI_API_KEY^).
    )
)

REM 6. Detect Tesseract OCR (optional OS binary for image/scanned-PDF OCR)
set "TESS_FOUND="
where tesseract >nul 2>&1 && set "TESS_FOUND=PATH"
if not defined TESS_FOUND if exist "C:\Program Files\Tesseract-OCR\tesseract.exe" set "TESS_FOUND=C:\Program Files\Tesseract-OCR\tesseract.exe"
if not defined TESS_FOUND if exist "C:\Program Files (x86)\Tesseract-OCR\tesseract.exe" set "TESS_FOUND=C:\Program Files (x86)\Tesseract-OCR\tesseract.exe"
if not defined TESS_FOUND if exist "%LOCALAPPDATA%\Programs\Tesseract-OCR\tesseract.exe" set "TESS_FOUND=%LOCALAPPDATA%\Programs\Tesseract-OCR\tesseract.exe"

if defined TESS_FOUND (
    echo [OK] Tesseract OCR detected: !TESS_FOUND!
) else (
    echo [WARN] Tesseract OCR binary not found ^(optional for image OCR^).
    echo        Install via: winget install UB-Mannheim.TesseractOCR
)
echo.

REM 7. Initialize SQLite database & run migrations
echo [..] Initializing database and applying schema migrations...
python -c "from database.migrations.migrator import run_migrations; res = run_migrations(); print('[OK] DB ready. Applied migrations:', res)"
if %ERRORLEVEL% neq 0 (
    echo [ERROR] Database initialization failed.
    pause
    exit /b 1
)

REM 8. Ensure trained ML model & vectorizer exist (or retrain if requested)
if "%FORCE_RETRAIN%"=="1" goto :do_train
if not exist "models\prompt_model.pkl" goto :do_train
if not exist "models\vectorizer.pkl" goto :do_train
echo [OK] Pre-trained ML model and vectorizer found.
goto :post_train

:do_train
echo [..] Fetching datasets, building splits, and training ML models...
if not exist "data\processed\train.csv" (
    python data/fetch_external_datasets.py
    python data/build_dataset.py
)
python models/train_model.py
if %ERRORLEVEL% neq 0 (
    echo [ERROR] Model training failed.
    pause
    exit /b 1
)

:post_train
echo.
echo [..] Running verification test suite (pytest)...
set "PYTHONIOENCODING=utf-8"
python -m pytest -q
if %ERRORLEVEL% neq 0 (
    echo [WARN] Some tests reported failures; review output above.
    pause
    exit /b 1
)

echo.
echo ============================================================================
echo   Setup Complete - PromptShield is ready.
echo ============================================================================

if "%RUN_APP%"=="1" goto :launch_app
goto :done

:launch_app
echo [..] Starting PromptShield server at http://127.0.0.1:5000 ...
echo      Browser will open automatically once the server is ready.
echo      Keep this window open while using PromptShield. Press Ctrl+C to stop.
powershell -NoProfile -WindowStyle Hidden -Command "Get-NetTCPConnection -LocalPort 5000 -State Listen -ErrorAction SilentlyContinue | Select-Object -ExpandProperty OwningProcess -Unique | ForEach-Object { $p = Get-CimInstance Win32_Process -Filter ('ProcessId=' + $_); if ($p.CommandLine -match 'app\.py') { Stop-Process -Id $_ -Force -ErrorAction SilentlyContinue } }"
start "" /B powershell -NoProfile -WindowStyle Hidden -Command "Start-Sleep -Milliseconds 400; 1..60 | ForEach-Object { try { (New-Object Net.Sockets.TcpClient('127.0.0.1',5000)).Close(); Start-Process 'http://127.0.0.1:5000'; exit 0 } catch { Start-Sleep -Milliseconds 300 } }"
python app.py
if %ERRORLEVEL% neq 0 (
    echo [ERROR] PromptShield server exited with an error.
    pause
    exit /b 1
)

:done

endlocal
exit /b 0
