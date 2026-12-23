@echo off
setlocal
title RELICTRA
cd /d "%~dp0"

if not exist "backend\relictra\__main__.py" (
  echo The other RELICTRA files are missing. Extract the whole ZIP file first,
  echo then run start.bat from the extracted folder.
  pause
  exit /b 1
)

rem The Windows package brings its own Python, kept apart from any other on this computer.
set "RUN=..\python\python.exe -E -s"
if exist "python\python.exe" goto run

set "RUN=..\.venv\Scripts\python.exe"
if exist ".venv\Scripts\python.exe" goto packages

set "PY="
for %%C in ("py -3" "python") do (
  if not defined PY (
    %%~C -c "import sys; sys.exit(sys.version_info < (3, 11))" >nul 2>nul && set "PY=%%~C"
  )
)
if not defined PY (
  echo RELICTRA needs Python 3.11 or newer.
  echo Install it from https://www.python.org/downloads/ and run this file again.
  pause
  exit /b 1
)
echo Preparing RELICTRA for first use...
%PY% -m venv .venv || goto failed

:packages
fc /b backend\requirements.txt .venv\installed.txt >nul 2>nul && goto run
echo Installing packages into the .venv folder...
.venv\Scripts\python.exe -m pip install --disable-pip-version-check -q -r backend\requirements.txt || goto failed
copy /y backend\requirements.txt .venv\installed.txt >nul

:run
cd backend
%RUN% -m relictra --open
if errorlevel 1 pause
exit /b

:failed
echo Setup did not finish. The message above says why.
pause
exit /b 1
