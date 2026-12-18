# FakeDevice Extractor launcher for Windows PowerShell.
# Usage: .\run.ps1 [action] [flags]   e.g. .\run.ps1 host-matrix
# If script execution is blocked: powershell -ExecutionPolicy Bypass -File .\run.ps1
$ErrorActionPreference = "Stop"
Set-Location -LiteralPath $PSScriptRoot
$py = Get-Command py -ErrorAction SilentlyContinue
if ($py) {
    & py -3 fakedevice_extractor.py @args
} elseif (Get-Command python -ErrorAction SilentlyContinue) {
    & python fakedevice_extractor.py @args
} else {
    Write-Host "Python 3 not found. Install it from https://www.python.org/downloads/ and tick 'Add python.exe to PATH'."
    exit 1
}
exit $LASTEXITCODE
