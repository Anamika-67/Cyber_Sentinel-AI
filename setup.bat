@echo off
setlocal enabledelayedexpansion

echo ================================================================
echo  CyberSentinel AI - First-Time Setup Script (Windows)
echo ================================================================
echo.

cd /d "%~dp0"

:: 1. Check Python installation (prefer Python 3.11-3.13)
set PYTHON_CMD=
where py >nul 2>&1
if %errorlevel%==0 (
    py -3.11 --version >nul 2>&1 && set PYTHON_CMD=py -3.11
    if not defined PYTHON_CMD (py -3.12 --version >nul 2>&1 && set PYTHON_CMD=py -3.12)
    if not defined PYTHON_CMD (py -3.13 --version >nul 2>&1 && set PYTHON_CMD=py -3.13)
)
if not defined PYTHON_CMD (
    where python >nul 2>&1
    if %errorlevel%==0 (
        set PYTHON_CMD=python
    )
)
if not defined PYTHON_CMD (
    echo [ERROR] Python 3.11 - 3.13 was not found in PATH.
    echo Please install Python from https://www.python.org/downloads/ and try again.
    exit /b 1
)

echo [1/5] Using Python command: %PYTHON_CMD%
%PYTHON_CMD% --version

:: 2. Create virtual environment if missing
if not exist ".venv\Scripts\python.exe" (
    echo [2/5] Creating local virtual environment (.venv)...
    %PYTHON_CMD% -m venv .venv
    if errorlevel 1 (
        echo [ERROR] Failed to create virtual environment.
        exit /b 1
    )
) else (
    echo [2/5] Virtual environment (.venv) already exists.
)

:: 3. Install dependencies (CPU-compatible PyTorch + FastAPI + Scikit-learn + OpenCV)
echo [3/5] Installing Python dependencies into .venv...
.venv\Scripts\python.exe -m pip install --upgrade pip
.venv\Scripts\pip.exe install --extra-index-url https://download.pytorch.org/whl/cpu -r requirements.txt
if errorlevel 1 (
    echo [ERROR] Dependency installation failed. Check internet connection and Python version.
    exit /b 1
)

:: 4. Initialize .env and SQLite database (non-destructive)
echo [4/5] Initializing SQLite database and configuration...
.venv\Scripts\python.exe -c "from backend.database import init_db; print('Database ready at:', init_db())"
if errorlevel 1 (
    echo [ERROR] Failed to initialize SQLite database.
    exit /b 1
)

:: 5. Verify or prepare trained models
echo [5/5] Checking detection models...
set MISSING_MODELS=0
if not exist "backend\models\phishing_model.joblib" set MISSING_MODELS=1
if not exist "backend\models\url_model.joblib" set MISSING_MODELS=1
if not exist "backend\models\deepfake_model" set MISSING_MODELS=1

if "%MISSING_MODELS%"=="1" (
    echo One or more models are not yet prepared locally. Running training and model preparation...
    .venv\Scripts\python.exe backend\training\run_all_training.py
    if errorlevel 1 (
        echo [WARNING] Model preparation reported an error. Review output above before launching.
        exit /b 1
    )
) else (
    echo All detection models are already present locally for offline execution.
)

echo.
echo ================================================================
echo  Setup Complete! Run run.bat to start CyberSentinel AI locally.
echo ================================================================
endlocal
