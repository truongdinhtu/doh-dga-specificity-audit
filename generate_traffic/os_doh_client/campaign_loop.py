"""Back-to-back Probe-5 replication sessions (revision round), run by launchd agent
vn.edu.tdtu.doh-audit.r3. Create logs/STOP to end the campaign after the current session."""
import os, subprocess, sys, time
from datetime import datetime
HERE = os.path.dirname(os.path.abspath(__file__)); os.chdir(HERE)
os.environ['PATH'] = '/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin'
now = lambda: datetime.now().strftime('%F %T')
while not os.path.exists('logs/STOP'):
    print(f'=== {now()} start', flush=True)
    rc = subprocess.run([sys.executable, 'run_session_macos.py']).returncode
    print(f'=== {now()} exit {rc}', flush=True)
    time.sleep(600 if rc == 0 else 300)   # 10-min pause between sessions; 5-min retry on abort
print(f'=== {now()} STOP file found, campaign ended', flush=True)
