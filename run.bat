@echo off
setlocal

cd /d "%~dp0"

if not exist ".venv\Scripts\python.exe" (
    echo [ERROR] Virtual environment not found. Please run setup.bat first.
    exit /b 1
)

echo ================================================================
echo  Starting CyberSentinel AI Local Server
echo  Website : http://127.0.0.1:8000/
echo  API Docs: http://127.0.0.1:8000/docs
echo  Health  : http://127.0.0.1:8000/api/health
echo ================================================================
echo Press Ctrl+C to stop the server.
echo.

.venv\Scripts\python.exe -m uvicorn backend.main:app --host 127.0.0.1 --port 8000

endlocal
