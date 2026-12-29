@echo off
title NetShield AI - Cyber Defense Platform
color 0B
echo.
echo ============================================================
echo   NETSHIELD AI - Network Intrusion Detection Platform
echo   AI-Powered SOC Dashboard with RBAC User Management
echo ============================================================
echo.
echo [*] Starting NetShield AI Server...
echo [*] Please wait while the server initializes...
echo.
cd /d "%~dp0"
if exist "..\venv\Scripts\python.exe" (
  "..\venv\Scripts\python.exe" run_server.py
) else (
  python run_server.py
)
echo.
echo [!] Server stopped. Press any key to exit.
pause >nul
