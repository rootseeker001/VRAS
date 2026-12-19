<#
.SYNOPSIS
  VRAS Windows agent installer: install, update or remove.

.DESCRIPTION
  Install : downloads the latest released vras-agent.exe (checks its SHA-256), registers this machine with your
            VRAS server, locks down the config folder and schedules an hourly inventory run as SYSTEM.
  Update  : -UpdateOnly replaces the program with a newer release and keeps the registration and schedule.
  Jobs    : -AllowJobs opts this machine in to "Update now" from the dashboard (approved Windows updates and winget app
            upgrades, signed by your VRAS server). It runs `vras-agent allow-jobs`: pins the server's signing key and
            adds a second scheduled task, "VRAS Agent Jobs", that asks for approved jobs every 5 minutes as SYSTEM.
            Running it means you accept winget's package and source agreements for the upgrades it will be asked
            to do. Use -RevokeJobs to opt out again.
            Add -AllowReboot to also let an administrator ask for a restart after an update, but only when the update
            says one is needed. It is scheduled 10 minutes ahead and `shutdown /a` cancels it. Off by default; run
            -AllowJobs again without -AllowReboot to turn it off.
            Add -AllowScripts to also let an administrator run a SAVED SCRIPT here (one that a second admin approved
            and that is approved again as a job). A script can do anything SYSTEM can, so this is a separate switch.
            Off by default; run -AllowJobs again without -AllowScripts to turn it off.
  Projects: -ScanPath C:\src\myapp (more than one allowed, e.g. -ScanPath 'C:\a','C:\b') lets VRAS read the dependency
            files of your own projects in those folders (requirements.txt, package-lock.json, go.sum, pom.xml and a
            few more) for the Packages page. Off unless you name a folder. Later:
            & "$env:ProgramFiles\VRAS\vras-agent.exe" scan-paths add|remove|list|clear [FOLDER]
  Remove  : -Uninstall deletes the scheduled tasks, the program and the saved credentials from this machine.
            (Delete the machine in the VRAS dashboard too, so its token stops working.)

  Run in an elevated (Administrator) PowerShell.

.EXAMPLE
  # Install. Copy the exact command from the dashboard (Machines > Add machine); it contains a one-time token.
  .\install.ps1 -Server https://vras-api.onrender.com/api/v1 -OrgToken vras_org_xxxxxxxx

.EXAMPLE
  # Install from a file you already have (offline machines, or a build you made yourself)
  .\install.ps1 -Server https://... -OrgToken vras_org_xxx -Binary .\vras-agent.exe

.EXAMPLE
  # Opt in to "Update now" (after installing, or on a machine that already has the agent)
  .\install.ps1 -AllowJobs
  .\install.ps1 -AllowJobs -AllowReboot
  .\install.ps1 -AllowJobs -AllowScripts
  .\install.ps1 -RevokeJobs

.EXAMPLE
  .\install.ps1 -UpdateOnly            # newest release
  .\install.ps1 -UpdateOnly -Version 0.3.0
  .\install.ps1 -Uninstall
#>
param(
    [string]$Server,
    [string]$OrgToken,
    [string]$Binary,
    [string]$Version = "latest",
    [string]$ReleaseBase = "https://github.com/rootseeker001/VRAS/releases",
    [switch]$UpdateOnly,
    [switch]$Uninstall,
    [switch]$AllowJobs,
    [switch]$AllowReboot,
    [switch]$AllowScripts,
    [switch]$RevokeJobs,
    [string[]]$ScanPath
)
$ErrorActionPreference = "Stop"
# Windows PowerShell 5.1 negotiates old TLS versions unless told otherwise; GitHub needs 1.2.
try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 } catch { }
$ProgressPreference = "SilentlyContinue"   # 5.1 downloads are very slow with the progress bar

$taskName   = "VRAS Agent"
$jobsTask   = "VRAS Agent Jobs"
$installDir = Join-Path $env:ProgramFiles "VRAS"
$exe        = Join-Path $installDir "vras-agent.exe"
$configDir  = Join-Path $env:ProgramData "vras"

$principalCheck = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principalCheck.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Run this script from an elevated (Administrator) PowerShell."
}

function Get-VerifiedAgent {
    # Returns the path of a vras-agent.exe that is known to match the published checksum.
    if ($Binary) {
        if (-not (Test-Path $Binary)) { throw "Agent binary not found at $Binary" }
        return (Resolve-Path $Binary).Path
    }
    $base = if ($Version -eq "latest") { "$ReleaseBase/latest/download" } else { "$ReleaseBase/download/agent-v$Version" }
    $tmp = Join-Path ([IO.Path]::GetTempPath()) ("vras-" + [Guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Path $tmp | Out-Null
    $file = Join-Path $tmp "vras-agent.exe"
    Write-Host "Downloading $base/vras-agent.exe"
    Invoke-WebRequest -UseBasicParsing -Uri "$base/vras-agent.exe" -OutFile $file
    Invoke-WebRequest -UseBasicParsing -Uri "$base/SHA256SUMS" -OutFile (Join-Path $tmp "SHA256SUMS")
    $line = Get-Content (Join-Path $tmp "SHA256SUMS") | Where-Object { $_ -match "\svras-agent\.exe\s*$" } | Select-Object -First 1
    if (-not $line) { throw "SHA256SUMS has no entry for vras-agent.exe; refusing to install." }
    $expected = ($line -split "\s+")[0].ToLower()
    $actual = (Get-FileHash -Algorithm SHA256 $file).Hash.ToLower()
    if ($actual -ne $expected) {
        Remove-Item $tmp -Recurse -Force
        throw "Checksum mismatch (expected $expected, got $actual). The download is damaged or was tampered with; nothing was installed."
    }
    Write-Host "Checksum OK ($actual)"
    return $file
}

if ($AllowJobs -or $RevokeJobs) {
    if (-not (Test-Path $exe)) { throw "The agent is not installed here; run the installer first." }
    if ($AllowReboot -and -not $AllowJobs) { throw "-AllowReboot only works together with -AllowJobs." }
    if ($AllowScripts -and -not $AllowJobs) { throw "-AllowScripts only works together with -AllowJobs." }
    if ($RevokeJobs) { & $exe allow-jobs --revoke }
    else {
        $jobArgs = @()
        if ($AllowReboot) { $jobArgs += '--allow-reboot' }
        if ($AllowScripts) { $jobArgs += '--allow-scripts' }
        & $exe allow-jobs @jobArgs
    }
    if ($LASTEXITCODE -ne 0) { throw "allow-jobs failed (exit code $LASTEXITCODE)." }
    return
}

if ($Uninstall) {
    foreach ($name in @($taskName, $jobsTask)) {
        if (Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue) {
            Stop-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
            Unregister-ScheduledTask -TaskName $name -Confirm:$false
        }
    }
    foreach ($dir in @($installDir, $configDir)) {
        if (Test-Path $dir) { Remove-Item $dir -Recurse -Force }
    }
    Write-Host "VRAS agent removed from this machine."
    Write-Host "Also delete the machine in the VRAS dashboard (Machines) so its token stops working."
    return
}

if ($UpdateOnly) {
    if (-not (Test-Path $exe)) { throw "The agent is not installed here; run the installer without -UpdateOnly first." }
    $new = Get-VerifiedAgent
    foreach ($name in @($taskName, $jobsTask)) {
        if (Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue) { Stop-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue }
    }
    Copy-Item $new $exe -Force
    # Older installs created the tasks so that Windows would not start them on battery power: allow it.
    foreach ($name in @($taskName, $jobsTask)) {
        $t = Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
        if ($t) {
            $st = $t.Settings
            $st.DisallowStartIfOnBatteries = $false
            $st.StopIfGoingOnBatteries = $false
            Set-ScheduledTask -TaskName $name -Settings $st | Out-Null
        }
    }
    Write-Host ("Updated: " + (& $exe --version))
    return
}

if (-not $Server -or -not $OrgToken) {
    throw "Both -Server and -OrgToken are required. Copy the command from the dashboard (Machines > Add machine)."
}

$agentFile = Get-VerifiedAgent
New-Item -ItemType Directory -Force $installDir | Out-Null
Copy-Item $agentFile $exe -Force
Write-Host ("Installed " + (& $exe --version))

# Pass the org token via the environment rather than the command line.
$env:VRAS_ORG_TOKEN = $OrgToken
try {
    & $exe register --server $Server
    if ($LASTEXITCODE -ne 0) { throw "Registration failed (exit code $LASTEXITCODE)." }
} finally {
    Remove-Item Env:VRAS_ORG_TOKEN -ErrorAction SilentlyContinue
}

foreach ($folder in $ScanPath) {
    & $exe scan-paths add $folder
    if ($LASTEXITCODE -ne 0) { Write-Warning "Could not add $folder as a project folder (see the message above)." }
}

# The config folder holds the agent token: restrict it to SYSTEM and Administrators.
icacls $configDir /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F" | Out-Null

$action    = New-ScheduledTaskAction -Execute $exe -Argument "run"
$trigger   = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) `
                 -RepetitionInterval (New-TimeSpan -Hours 1) `
                 -RepetitionDuration (New-TimeSpan -Days 3650)
$principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
# AllowStartIfOnBatteries: by default Windows does not start a task while a laptop runs on battery, so reports would silently stop.
$settings  = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Minutes 30)
Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger `
    -Principal $principal -Settings $settings -Force | Out-Null

Write-Host "Installed. The first inventory run starts in about a minute, then hourly."
Write-Host "Check status: Get-ScheduledTaskInfo -TaskName '$taskName'"
