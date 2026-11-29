# Resolve N random .com names through the OS resolver (used by the macOS-side pre-check capture).
param([int]$N = 10)
1..$N | ForEach-Object {
  $name = -join ((97..122) | Get-Random -Count 14 | ForEach-Object { [char]$_ })
  try { Resolve-DnsName "$name.com" -Type A -ErrorAction Stop -QuickTimeout | Out-Null; "ok" } catch { "nx" }
} | Group-Object | ForEach-Object { "$($_.Name)=$($_.Count)" }
