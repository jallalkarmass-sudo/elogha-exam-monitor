@echo off
chcp 65001 >nul
title 5. Desactiver Demarrage Auto Elogha Monitor
powershell -NoProfile -ExecutionPolicy Bypass -Command ^
  "$startup = [Environment]::GetFolderPath('Startup'); " ^
  "Remove-Item -Force -ErrorAction SilentlyContinue (Join-Path $startup 'Elogha_Exam_Monitor.lnk'); " ^
  "Get-CimInstance Win32_Process -Filter \"Name='pythonw.exe' OR Name='python.exe'\" | Where-Object { $_.CommandLine -like '*elogha-monitor*monitor.py*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }"

echo.
echo [OK] Demarrage automatique desactive et processus arrete.
pause
