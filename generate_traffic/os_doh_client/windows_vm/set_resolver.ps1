# Point the VM's OS resolver at one public DoH resolver, DoH required (no UDP fallback, no auto-upgrade),
# i.e. the same per-server setting the original sessions used (DohFlags=17, fixed template).
param([Parameter(Mandatory)][ValidateSet('cloudflare','google','quad9')][string]$Resolver)
$ip  = @{cloudflare='1.1.1.1'; google='8.8.8.8'; quad9='9.9.9.9'}[$Resolver]
$tpl = @{cloudflare='https://cloudflare-dns.com/dns-query'; google='https://dns.google/dns-query';
         quad9='https://dns.quad9.net/dns-query'}[$Resolver]
$g = (Get-NetAdapter -Name Ethernet).InterfaceGuid
$k = "HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\InterfaceSpecificParameters\$g\DohInterfaceSettings\Doh\$ip"
New-Item -Path $k -Force | Out-Null
New-ItemProperty -Path $k -Name DohFlags -PropertyType QWord -Value 17 -Force | Out-Null
New-ItemProperty -Path $k -Name DohTemplate -PropertyType String -Value $tpl -Force | Out-Null
Set-DnsClientServerAddress -InterfaceAlias Ethernet -ServerAddresses $ip
Set-DnsClientServerAddress -InterfaceAlias Ethernet -ServerAddresses $ip   # (re-apply: picks up DoH key)
Clear-DnsClientCache
Get-DnsClientServerAddress -InterfaceAlias Ethernet -AddressFamily IPv4 | ForEach-Object { "dns=" + ($_.ServerAddresses -join ',') }
Get-DnsClientServerAddress -InterfaceAlias Ethernet -AddressFamily IPv6 | ForEach-Object { "dns6=" + ($_.ServerAddresses -join ',') }
"doh=" + (Get-ItemProperty $k).DohTemplate + " flags=" + (Get-ItemProperty $k).DohFlags
