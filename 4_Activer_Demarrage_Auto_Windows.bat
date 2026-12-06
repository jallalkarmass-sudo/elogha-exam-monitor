@echo off
chcp 65001 >nul
title 4. Activer Surveillance Elogha au Demarrage Windows
cd /d "%~dp0"

set "DIR=%~dp0"
set "PYW=%DIR%.venv\Scripts\pythonw.exe"
set "SCRIPT=%DIR%monitor.py"

powershell -NoProfile -ExecutionPolicy Bypass -Command ^
  "$ws = New-Object -ComObject WScript.Shell; " ^
  "$startup = [Environment]::GetFolderPath('Startup'); " ^
  "$lnk = $ws.CreateShortcut((Join-Path $startup 'Elogha_Exam_Monitor.lnk')); " ^
  "$lnk.TargetPath = '%PYW%'; " ^
  "$lnk.Arguments = '\"%SCRIPT%\" --quiet'; " ^
  "$lnk.WorkingDirectory = '%DIR%'; " ^
  "$lnk.Description = 'Surveillance 24/24h Session Examen Elogha'; " ^
  "$lnk.Save()"

echo.
echo [OK] Surveillance automatique activee au demarrage de Windows (en arriere-plan).
echo      Journal consulte dans : %DIR%data\monitor.log
echo.
set /p RUNNOW="Lancer maintenant en arriere-plan ? (O/N) : "
if /I "%RUNNOW%"=="O" start "" "%PYW%" "%SCRIPT%" --quiet
pause
