# Probe-5 replication (revision round), Windows OS-level DoH client, one session.
# Runs INSIDE the VM as a scheduled task (survives SSH disconnects). Started by the macOS-side
# orchestrator windows_vm/run_session_windows.py, which also does the pre-check and collects the files.
#
# Same capture method as the original run_full_experiment.bat (pktmon, full packets, pcapng export),
# with the filter widened from "resolver:443" to "resolver (any port) OR port 53" so plaintext-DNS
# leaks and QUIC would be visible, as in the macOS sessions. Gap 200 s and per-session seed, as macOS.
param(
  [Parameter(Mandatory)][ValidateSet('cloudflare','google','quad9')][string]$Resolver,
  [Parameter(Mandatory)][long]$Seed,
  [Parameter(Mandatory)][string]$Base,
  [int]$Blocks = 8, [int]$BlockSec = 150, [int]$GapSec = 200
)
$ErrorActionPreference = 'Continue'
$ip  = @{cloudflare='1.1.1.1'; google='8.8.8.8'; quad9='9.9.9.9'}[$Resolver]
$out = 'C:\doh_audit\out'
$py  = 'C:\Program Files\Python312-arm64\python.exe'
$log = "$out\$Base.log"
"start $(Get-Date -Format o) resolver=$Resolver ip=$ip seed=$Seed" | Out-File $log -Encoding utf8

pktmon stop 2>&1 | Out-Null
pktmon filter remove 2>&1 | Out-Null
pktmon filter add -i $ip 2>&1 | Out-File $log -Append -Encoding utf8
pktmon filter add -p 53 2>&1 | Out-File $log -Append -Encoding utf8
pktmon start --capture --pkt-size 0 -f "$out\$Base.etl" 2>&1 | Out-File $log -Append -Encoding utf8
Start-Sleep 3

$t0 = (Get-Date).ToUniversalTime().ToString('o')
& $py C:\doh_audit\os_doh_experiment_windows.py --blocks $Blocks --block-seconds $BlockSec `
      --gap-seconds $GapSec --seed $Seed --out "$out\${Base}_gen" *>> $log
$rc = $LASTEXITCODE
Start-Sleep 70

pktmon stop 2>&1 | Out-File $log -Append -Encoding utf8
pktmon pcapng "$out\$Base.etl" -o "$out\$Base.pcapng" 2>&1 | Out-File $log -Append -Encoding utf8
Remove-Item "$out\$Base.etl" -ErrorAction SilentlyContinue
$bj = Get-ChildItem "$out\${Base}_gen\blocks_*.json" -ErrorAction SilentlyContinue | Select-Object -First 1
@{ session_id = $Base; resolver = $Resolver; resolver_ip = $ip; seed = $Seed; generator_rc = $rc;
   started_utc = $t0; finished_utc = (Get-Date).ToUniversalTime().ToString('o');
   blocks_json = $(if ($bj) { "${Base}_gen/$($bj.Name)" } else { $null });
   os_build = (Get-CimInstance Win32_OperatingSystem).BuildNumber; host = $env:COMPUTERNAME
} | ConvertTo-Json | Out-File "$out\$Base.done" -Encoding ascii
