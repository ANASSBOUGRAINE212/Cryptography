@echo off
setlocal
cd /d "%~dp0mobile"
if errorlevel 1 exit /b 1
flutter pub get
if errorlevel 1 exit /b 1
flutter run --dart-define=API_BASE_URL=http://10.0.2.2:8080
