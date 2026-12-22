@echo off
setlocal
cd /d "%~dp0"
if not defined CRYPTOSHIELD_MONITOR_PASSWORD (
    echo Choose a password for the CryptoShield web monitor.
    set /p "CRYPTOSHIELD_MONITOR_PASSWORD=Monitor password: "
)
if not defined CRYPTOSHIELD_MONITOR_PASSWORD echo Dashboard disabled because no monitor password was provided.
python -m backend.run_services
if errorlevel 1 (
    echo.
    echo Backend services stopped. Install Python dependencies with:
    echo python -m pip install -r backend\requirements.txt
    pause
)
