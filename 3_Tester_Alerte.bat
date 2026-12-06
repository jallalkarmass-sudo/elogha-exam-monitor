@echo off
chcp 65001 >nul
title 3. Test Alerte Email + Notification Elogha
cd /d "%~dp0"
.venv\Scripts\python.exe monitor.py --test-alert
pause
