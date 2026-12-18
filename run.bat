@echo off
rem FakeDevice Extractor launcher for Windows (x86_64; 32-bit x86 runs
rem the menu but most helper tools are 64-bit only - see host-matrix).
setlocal
cd /d "%~dp0"
where py >nul 2>nul
if %ERRORLEVEL%==0 (
  py -3 fakedevice_extractor.py %*
) else (
  where python >nul 2>nul
  if %ERRORLEVEL%==0 (
    python fakedevice_extractor.py %*
  ) else (
    echo Python 3 not found. Install it from https://www.python.org/downloads/
    echo and tick "Add python.exe to PATH", then re-run run.bat.
    exit /b 1
  )
)
exit /b %ERRORLEVEL%
