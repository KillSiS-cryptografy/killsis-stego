@echo off
setlocal
cd /d %~dp0
python -m pip install --upgrade pip
python -m pip install -r requirements.txt pyinstaller
python tests\test_stego.py
if errorlevel 1 exit /b 1
python -m PyInstaller --noconfirm killsis-stego.spec
if errorlevel 1 exit /b 1
copy /y config.example.json dist\config.json
echo built dist\killsis-stego.exe
endlocal
