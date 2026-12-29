@echo off
title ABCD - Network Intrusion Detection & Cyber Defense Platform
cd /d "%~dp0"
echo =========================================================================
echo   Launching ABCD Network Intrusion Detection System (FastAPI + Dashboard)
echo =========================================================================
python run_server.py
pause
