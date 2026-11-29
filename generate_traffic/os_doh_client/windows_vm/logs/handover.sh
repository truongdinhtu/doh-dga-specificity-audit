#!/bin/zsh
cd /Users/tutruong/Desktop/Paper03-DNS-over-HTTPS/Artifact_IEEEAccess/generate_traffic/os_doh_client/windows_vm
while kill -0 80578 2>/dev/null; do sleep 20; done
rm -f logs/STOP
echo "=== $(date '+%Y-%m-%d %H:%M:%S') handover: campaign restarted with refined leak check (next: quad9)" >> logs/campaign.log
nohup python3 -u campaign_windows.py 2 >> logs/campaign.log 2>&1 &
P=$!
caffeinate -i -s -m -w $P &
echo $P > logs/campaign.pid
