param([switch]$Purge)
$ErrorActionPreference = 'Stop'
$Name    = 'Tally2ApiRelay'
$DataDir = Join-Path $env:ProgramData 'Tally2ApiRelay'

if (Get-Service $Name -ErrorAction SilentlyContinue) {
  Stop-Service $Name -Force -ErrorAction SilentlyContinue
  & sc.exe delete $Name | Out-Null
  Write-Host 'Service removed.'
}
Remove-NetFirewallRule -DisplayName 'Tally2Api Relay' -ErrorAction SilentlyContinue
Remove-Item -Recurse -Force (Join-Path $env:ProgramFiles 'Tally2ApiRelay') -ErrorAction SilentlyContinue

$queued = @(Get-ChildItem (Join-Path $DataDir 'queue') -Filter *.job -ErrorAction SilentlyContinue).Count
if ($Purge) {
  if ($queued) { Write-Host "Deleting $queued request(s) that were never delivered." -ForegroundColor Yellow }
  Remove-Item -Recurse -Force $DataDir -ErrorAction SilentlyContinue
  Write-Host 'Settings, logs and queue deleted.'
} else {
  Write-Host "Settings, logs and queue kept in $DataDir (re-installing resumes them; -Purge deletes them)."
  if ($queued) { Write-Host "$queued request(s) are still waiting to be delivered." -ForegroundColor Yellow }
}
