# Register and start the session as a one-shot scheduled task (SYSTEM, highest privileges), so the
# 95-minute session does not depend on the SSH connection that launched it.
param([Parameter(Mandatory)][string]$Resolver, [Parameter(Mandatory)][long]$Seed, [Parameter(Mandatory)][string]$Base,
      [int]$Blocks = 8, [int]$BlockSec = 150, [int]$GapSec = 200)
$arg = "-NoProfile -ExecutionPolicy Bypass -File C:\doh_audit\run_session_windows.ps1 -Resolver $Resolver -Seed $Seed -Base $Base -Blocks $Blocks -BlockSec $BlockSec -GapSec $GapSec"
$a = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument $arg
$p = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
$s = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Hours 4) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
Register-ScheduledTask -TaskName 'doh_audit_session' -Action $a -Principal $p -Settings $s -Force | Out-Null
Start-ScheduledTask -TaskName 'doh_audit_session'
"started $Base"
