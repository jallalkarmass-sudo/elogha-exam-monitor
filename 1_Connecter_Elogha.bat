@echo off
chcp 65001 >nul
title 1. Connexion Elogha (UAE)
cd /d "%~dp0"
.venv\Scripts\python.exe connecter_session.py
pause
