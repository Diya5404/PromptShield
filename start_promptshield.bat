@echo off
setlocal
cd /d "%~dp0"

if not exist "venv\Scripts\python.exe" (
    call "%~dp0requirements.bat"
    exit /b %ERRORLEVEL%
)

echo ============================================================================
echo   Starting PromptShield SOC Server on http://127.0.0.1:5000
echo   Browser will open automatically once the server is listening.
echo   Keep this window open while using PromptShield. Press Ctrl+C to stop.
echo ============================================================================
powershell -NoProfile -WindowStyle Hidden -Command "Get-NetTCPConnection -LocalPort 5000 -State Listen -ErrorAction SilentlyContinue | Select-Object -ExpandProperty OwningProcess -Unique | ForEach-Object { $p = Get-CimInstance Win32_Process -Filter ('ProcessId=' + $_); if ($p.CommandLine -match 'app\.py') { Stop-Process -Id $_ -Force -ErrorAction SilentlyContinue } }"
start "" /B powershell -NoProfile -WindowStyle Hidden -Command "Start-Sleep -Milliseconds 400; 1..60 | ForEach-Object { try { (New-Object Net.Sockets.TcpClient('127.0.0.1',5000)).Close(); Start-Process 'http://127.0.0.1:5000'; exit 0 } catch { Start-Sleep -Milliseconds 300 } }"
call "venv\Scripts\activate.bat"
python app.py
if %ERRORLEVEL% neq 0 pause
endlocal
