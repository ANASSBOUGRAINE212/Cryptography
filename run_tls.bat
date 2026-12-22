@echo off
setlocal
cd /d "%~dp0"
python -m backend.crypto.tls_manager
if errorlevel 1 (
    echo.
    echo Could not start the TLS manager. Make sure Python is installed and available as "python".
    pause
)
