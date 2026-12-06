@echo off
chcp 65001 >nul
title 2. Surveillance Elogha 24/24h (Session d'examen)
cd /d "%~dp0"
.venv\Scripts\python.exe monitor.py
pause
