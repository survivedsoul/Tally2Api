<#
  Installs (or upgrades) the Tally2Api Relay as a Windows service that starts with Windows.
  Run install.cmd (it asks for administrator rights). Re-running it upgrades in place and keeps
  the existing settings and any queued requests.

    install.cmd
    install.cmd -Target https://tally2api.onrender.com -RelayKey <base64 key from the server>
    install.cmd -Port 8081 -Workers 6
#>
param(
  [string]$Target,
  [string]$RelayKey,
  [int]$Port = 0,
  [int]$Workers = 0,
  [switch]$AllowRemote
)
$ErrorActionPreference = 'Stop'

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
  [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { throw 'Run install.cmd (needs administrator rights).' }

$Name       = 'Tally2ApiRelay'
$InstallDir = Join-Path $env:ProgramFiles 'Tally2ApiRelay'
$DataDir    = Join-Path $env:ProgramData 'Tally2ApiRelay'
$Exe        = Join-Path $InstallDir 'Tally2ApiRelay.exe'
$ConfigFile = Join-Path $DataDir 'config.json'
$Source     = Join-Path $PSScriptRoot 'Tally2ApiRelay.cs'

function Step($msg) { Write-Host "==> $msg" -ForegroundColor Cyan }

# ---- 1. Compile with the C# compiler that ships with Windows (.NET Framework 4.x) ----
Step 'Building Tally2ApiRelay.exe'
$csc = @("$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\csc.exe",
         "$env:WINDIR\Microsoft.NET\Framework\v4.0.30319\csc.exe") | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $csc) { throw '.NET Framework 4.6+ is required (csc.exe not found). Install it from Microsoft, then re-run.' }
$tmpExe = Join-Path ([IO.Path]::GetTempPath()) "Tally2ApiRelay-$([Guid]::NewGuid().ToString('N')).exe"
& $csc -nologo -optimize -target:exe "-out:$tmpExe" -r:System.dll -r:System.Core.dll -r:System.Net.Http.dll `
  -r:System.Web.Extensions.dll -r:System.Security.dll -r:System.ServiceProcess.dll $Source
if ($LASTEXITCODE -ne 0) { throw 'Build failed (see errors above).' }

# ---- 2. Settings: keep what an earlier install saved, override with what was passed ----
Step "Writing settings to $ConfigFile"
$cfg = [ordered]@{ Port = 8080; Target = 'https://tally2api.onrender.com'; RelayKey = ''; Workers = 4; ChunkKB = 1024;
                   ReplyWaitSec = 90; RequestTimeoutSec = 120; MaxBackoffSec = 300; MaxBodyMB = 30; AllowRemote = $false }
if (Test-Path $ConfigFile) {
  $old = Get-Content $ConfigFile -Raw | ConvertFrom-Json
  foreach ($p in $old.PSObject.Properties) { $cfg[$p.Name] = $p.Value }
}
if ($Target)      { $cfg.Target = $Target.TrimEnd('/') }
if ($RelayKey)    { $cfg.RelayKey = $RelayKey.Trim() }
if ($Port -gt 0)  { $cfg.Port = $Port }
if ($Workers -gt 0) { $cfg.Workers = $Workers }
if ($AllowRemote) { $cfg.AllowRemote = $true }
$newKey = $false
if (-not $cfg.RelayKey) { $cfg.RelayKey = (& $tmpExe genkey).Trim(); $newKey = $true }

# Data folder (queue holds Tally data and the config holds the key): SYSTEM + Administrators only.
New-Item -ItemType Directory -Force $DataDir, (Join-Path $DataDir 'queue'), (Join-Path $DataDir 'failed'), (Join-Path $DataDir 'logs') | Out-Null
& icacls $DataDir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' /T /Q | Out-Null
[IO.File]::WriteAllText($ConfigFile, ($cfg | ConvertTo-Json), (New-Object Text.UTF8Encoding($false)))

# ---- 3. Stop what is using the port: an older version of this service, or the old tally-relay.ps1 ----
$svc = Get-Service $Name -ErrorAction SilentlyContinue
if ($svc -and $svc.Status -ne 'Stopped') {
  Step 'Stopping the running relay service (queued requests are kept)'
  Stop-Service $Name -Force
  (Get-Service $Name).WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30))
}
Get-CimInstance Win32_Process -Filter "Name='powershell.exe' OR Name='pwsh.exe'" |
  Where-Object { $_.CommandLine -match 'tally-relay\.ps1' } |
  ForEach-Object { Step "Stopping old tally-relay.ps1 (PID $($_.ProcessId))"; Stop-Process -Id $_.ProcessId -Force }

# ---- 4. Install files and register the service ----
Step "Installing to $InstallDir"
New-Item -ItemType Directory -Force $InstallDir | Out-Null
Move-Item -Force $tmpExe $Exe

if (-not $svc) {
  Step 'Registering Windows service (starts automatically with Windows)'
  & sc.exe create $Name binPath= "`"$Exe`"" start= auto DisplayName= 'Tally2Api Relay' | Out-Null
  if ($LASTEXITCODE -ne 0) { throw "sc.exe create failed ($LASTEXITCODE)" }
} else {
  & sc.exe config $Name binPath= "`"$Exe`"" start= auto | Out-Null
}
& sc.exe description $Name 'Forwards Tally requests to Tally2Api: encrypted, chunked, queued and retried until delivered.' | Out-Null
# If the process ever dies, Windows restarts it (5 s, 10 s, then every 30 s).
& sc.exe failure $Name reset= 86400 actions= restart/5000/restart/10000/restart/30000 | Out-Null
& sc.exe failureflag $Name 1 | Out-Null

if ($cfg.AllowRemote) {
  Step "Allowing other PCs on the LAN to reach port $($cfg.Port)"
  Remove-NetFirewallRule -DisplayName 'Tally2Api Relay' -ErrorAction SilentlyContinue
  New-NetFirewallRule -DisplayName 'Tally2Api Relay' -Direction Inbound -Protocol TCP -LocalPort $cfg.Port `
    -Action Allow -Profile Domain, Private | Out-Null
}

# ---- 5. Start and check ----
Step 'Starting service'
Start-Service $Name
$status = $null
for ($i = 0; $i -lt 20 -and -not $status; $i++) {
  Start-Sleep -Milliseconds 500
  try { $status = Invoke-RestMethod "http://127.0.0.1:$($cfg.Port)/relay/status" -TimeoutSec 3 } catch { }
}
if (-not $status) {
  Write-Host "The service did not answer. Last log lines:" -ForegroundColor Red
  Get-ChildItem (Join-Path $DataDir 'logs') -Filter 'relay-*.log' | Sort-Object LastWriteTime | Select-Object -Last 1 |
    ForEach-Object { Get-Content $_.FullName -Tail 15 }
  exit 1
}

Write-Host ''
Write-Host 'Tally2Api Relay is installed and running.' -ForegroundColor Green
Write-Host "  Tally URL : http://localhost:$($cfg.Port)/api/sales   (same for every user on this PC)"
Write-Host "  Server    : $($cfg.Target)"
Write-Host "  Queued    : $($status.queued)    Failed: $($status.failed)"
Write-Host "  Logs      : $DataDir\logs"
Write-Host "  Status    : `"$Exe`" status"
if ($newKey) {
  Write-Host ''
  Write-Host 'A new RelayKey was generated. Add it to the server (Render > Environment) as RELAY_KEY:' -ForegroundColor Yellow
  Write-Host "  RELAY_KEY=$($cfg.RelayKey)" -ForegroundColor Yellow
  Write-Host 'Until then requests wait in the queue and are sent as soon as the key matches.'
}
