@echo off
setlocal
cd /d "%~dp0mobile"
if errorlevel 1 exit /b 1
echo Find your computer IPv4 address by running ipconfig in another Command Prompt.
set /p API_HOST=Enter your computer IPv4 address (example 192.168.1.25): 
if "%API_HOST%"=="" (
    echo No address entered.
    pause
    exit /b 1
)
flutter pub get
if errorlevel 1 exit /b 1
flutter devices
flutter run --dart-define=API_BASE_URL=http://%API_HOST%:8080
