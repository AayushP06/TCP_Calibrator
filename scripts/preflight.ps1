# scripts/preflight.ps1
# Run the Phase 4 deployment-readiness gate before exposing the sensor.
# Never binds a port, sniffs packets, or contacts the database.
#
# Usage:
#   .\scripts\preflight.ps1                      # check defaults (loopback bind)
#   .\scripts\preflight.ps1 --host 0.0.0.0
#   .\scripts\preflight.ps1 --json               # machine-readable report for CI
#
# Exits 0 when ready, 1 when blockers are present, so it can gate a pipeline.

[CmdletBinding()]
param(
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$Args
)

$ErrorActionPreference = 'Stop'

$RootDir = Split-Path -Parent $PSScriptRoot
$Python = Join-Path $RootDir '.venv\Scripts\python.exe'
if (-not (Test-Path $Python)) {
    $Python = 'python'
}

Push-Location $RootDir
try {
    & $Python -m tcptracker.cli deploy @Args
    exit $LASTEXITCODE
}
finally {
    Pop-Location
}
