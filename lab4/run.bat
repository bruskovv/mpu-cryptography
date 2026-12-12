@echo off
rem Lab 4 launcher: uses the Python bundled with DSH, where cryptography is installed.
setlocal
set "PY=C:\Users\brusk\.dsh\dsh-runtimes\dsh-primary-runtime\dependencies\python\python.exe"
if not exist "%PY%" goto missing
chcp 65001 >nul
set "PYTHONIOENCODING=utf-8"
"%PY%" "%~dp0main.py" %*
exit /b %ERRORLEVEL%
:missing
echo Python from DSH not found.
echo Install Python 3.9+ and cryptography: pip install -r requirements.txt
exit /b 1
