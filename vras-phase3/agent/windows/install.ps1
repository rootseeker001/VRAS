<#
.SYNOPSIS
  VRAS Windows agent installer.

.EXAMPLE
  # Run in an elevated (Administrator) PowerShell:
  .\install.ps1 -Server https://your-app.onrender.com/api/v1 -OrgToken vras_org_xxxxxxxx

  Installs vras-agent.exe, registers this machine, locks down the config
  folder, and schedules an hourly inventory run as SYSTEM.
#>
param(
    [Parameter(Mandatory = $true)][string]$Server,
    [Parameter(Mandatory = $true)][string]$OrgToken,
    [string]$Binary = ".\vras-agent.exe"
)
$ErrorActionPreference = "Stop"

$principalCheck = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principalCheck.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Run this script from an elevated (Administrator) PowerShell."
}
if (-not (Test-Path $Binary)) { throw "Agent binary not found at $Binary" }

$installDir = Join-Path $env:ProgramFiles "VRAS"
$exe = Join-Path $installDir "vras-agent.exe"
New-Item -ItemType Directory -Force $installDir | Out-Null
Copy-Item $Binary $exe -Force

# Pass the org token via the environment rather than the command line.
$env:VRAS_ORG_TOKEN = $OrgToken
try {
    & $exe register --server $Server
    if ($LASTEXITCODE -ne 0) { throw "Registration failed (exit code $LASTEXITCODE)." }
} finally {
    Remove-Item Env:VRAS_ORG_TOKEN -ErrorAction SilentlyContinue
}

# The config folder holds the agent token: restrict it to SYSTEM and Administrators.
$configDir = Join-Path $env:ProgramData "vras"
icacls $configDir /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F" | Out-Null

$action    = New-ScheduledTaskAction -Execute $exe -Argument "run"
$trigger   = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) `
                 -RepetitionInterval (New-TimeSpan -Hours 1) `
                 -RepetitionDuration (New-TimeSpan -Days 3650)
$principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
$settings  = New-ScheduledTaskSettingsSet -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Minutes 30)
Register-ScheduledTask -TaskName "VRAS Agent" -Action $action -Trigger $trigger `
    -Principal $principal -Settings $settings -Force | Out-Null

Write-Host "Installed. The first inventory run starts in about a minute, then hourly."
Write-Host "Check status: Get-ScheduledTaskInfo -TaskName 'VRAS Agent'"
