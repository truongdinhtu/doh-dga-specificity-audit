"""
Probe-5 replication (revision round), Windows OS-level DoH client in the UTM VM (the same VM, IP and
DoH configuration as the original Windows sessions). macOS-side orchestrator for ONE session:

  1. set the VM resolver (set_resolver.ps1: DoH required, fixed template, no UDP fallback);
  2. pre-check from the host on the VM's virtual link (bridge100): while the VM resolves random names,
     require TCP to the selected resolver only, no QUIC (UDP/443) and no port 53; else abort (exit 2);
  3. start the session inside the VM as a scheduled task (run_session_windows.ps1: pktmon capture,
     as in the original run_full_experiment.bat; generator with per-session seed, 200 s gaps);
  4. record an independent host-side audit capture on bridge100 for the whole session;
  5. wait for the VM's .done marker, copy pcapng / blocks json / log back, write session_<base>.json.

Usage: python3 run_session_windows.py --resolver cloudflare [--pilot]
"""
import argparse, fcntl, hashlib, json, os, random, subprocess, sys, time
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, '..', '..', '..', '..'))
OUT = os.path.join(ROOT, 'Code', 'data', 'csv_from_pcap', 'os_doh_client', 'windows', 'pcap')
AUD = os.path.join(ROOT, 'Code', 'data', 'csv_from_pcap', 'os_doh_client', 'windows', 'audit_bridge')
SSH = ['ssh', '-F', os.path.expanduser('~/.ssh/config.dohvm'), 'dohvm']
SCP = ['scp', '-q', '-F', os.path.expanduser('~/.ssh/config.dohvm')]
VM, IFACE = '192.168.64.3', 'bridge100'
IPS = {'cloudflare': '1.1.1.1', 'google': '8.8.8.8', 'quad9': '9.9.9.9'}
PS = 'powershell -NoProfile -ExecutionPolicy Bypass -File C:\\doh_audit\\'


def sh(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def vm(cmd, timeout=120):
    r = sh(SSH + [cmd], timeout=timeout)
    return r.returncode, (r.stdout + r.stderr).strip()


def count(pcap, flt):
    out = sh(['tshark', '-r', pcap, '-Y', flt, '-T', 'fields', '-e', 'frame.number']).stdout
    return len(out.split())


def sha256(p):
    h = hashlib.sha256()
    with open(p, 'rb') as f:
        for b in iter(lambda: f.read(1 << 20), b''): h.update(b)
    return h.hexdigest()


def precheck(ip, tmp):
    cap = subprocess.Popen(['dumpcap', '-q', '-i', IFACE, '-a', 'duration:14', '-f',
                            f'host {VM} and (port 53 or port 443 or port 853)', '-w', tmp],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(1.5); vm(PS + 'precheck_lookups.ps1 -N 10'); cap.wait()
    r = {'tcp_resolver': count(tmp, f'ip.addr=={ip} && tcp.port==443'),
         'tcp_other_resolvers': sum(count(tmp, f'ip.addr=={o} && tcp') for o in IPS.values() if o != ip),
         'quic': count(tmp, 'udp.port==443'), 'port53': count(tmp, 'udp.port==53 || tcp.port==53'),
         'dot853': count(tmp, 'tcp.port==853')}
    os.remove(tmp)
    return r


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--resolver', required=True, choices=list(IPS))
    ap.add_argument('--pilot', action='store_true', help='2+2 blocks of 45 s, 70 s gaps')
    a = ap.parse_args()
    os.makedirs(OUT, exist_ok=True); os.makedirs(AUD, exist_ok=True)
    lock = open(os.path.join(HERE, '.session.lock'), 'w')
    try: fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError: print('another Windows session is running', file=sys.stderr); sys.exit(3)

    ip = IPS[a.resolver]
    rc, out = vm(PS + f'set_resolver.ps1 -Resolver {a.resolver}')
    print(out, flush=True)
    if rc or f'dns={ip}' not in out: print('ABORT: set_resolver failed', file=sys.stderr); sys.exit(2)
    time.sleep(5)
    stamp = datetime.now().strftime('%Y%m%d_%H%M%S')
    pc = precheck(ip, os.path.join(AUD, f'.precheck_{stamp}.pcapng'))
    print('precheck', json.dumps(pc), flush=True)
    if pc['tcp_resolver'] == 0 or pc['tcp_other_resolvers'] or pc['quic'] or pc['port53'] or pc['dot853']:
        print('ABORT precheck', file=sys.stderr); sys.exit(2)

    base = f"{'pilot_' if a.pilot else ''}win_{a.resolver}_{stamp}"
    seed = int(stamp.replace('_', '')) % 2_000_000_011
    blocks, bsec, gap = (2, 45, 70) if a.pilot else (8, 150, 200)
    audit = os.path.join(AUD, f'{base}_bridge.pcapng')
    cap = subprocess.Popen(['dumpcap', '-q', '-i', IFACE, '-f', f'host {VM} and (host {ip} or port 53 or udp port 443)',
                            '-w', audit], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    rc, out = vm(PS + f'start_task.ps1 -Resolver {a.resolver} -Seed {seed} -Base {base} '
                      f'-Blocks {blocks} -BlockSec {bsec} -GapSec {gap}')
    print(f'[{stamp}] {out} seed={seed}', flush=True)
    if rc or 'started' not in out:
        cap.terminate(); print('ABORT: could not start VM task', file=sys.stderr); sys.exit(2)

    expect = 2 * blocks * bsec + (2 * blocks - 1) * gap + 90
    deadline = time.time() + expect + 3600
    time.sleep(expect * 0.9)
    while time.time() < deadline:
        rc, out = vm(f'if exist C:\\doh_audit\\out\\{base}.done echo DONE', timeout=60)
        if 'DONE' in out: break
        time.sleep(60)
    cap.terminate(); cap.wait()
    if 'DONE' not in out:
        print('ABORT: VM session did not finish in time', file=sys.stderr); sys.exit(4)

    for f in (f'{base}.pcapng', f'{base}.done', f'{base}.log'):
        sh(SCP + [f'dohvm:C:/doh_audit/out/{f}', OUT])
    meta_vm = json.load(open(os.path.join(OUT, f'{base}.done'), encoding='utf-8-sig'))
    if meta_vm.get('blocks_json'):
        os.makedirs(os.path.join(OUT, f'{base}_gen'), exist_ok=True)
        sh(SCP + [f"dohvm:C:/doh_audit/out/{meta_vm['blocks_json']}", os.path.join(OUT, f'{base}_gen')])
    pcap = os.path.join(OUT, f'{base}.pcapng')
    meta = {**meta_vm, 'pilot': a.pilot, 'precheck': pc, 'capture': 'pktmon (in VM), as original',
            'pcap': os.path.basename(pcap), 'pcap_sha256': sha256(pcap),
            'resolver_tcp_packets': count(pcap, f'ip.addr=={ip} && tcp'),
            'resolver_quic_packets': count(pcap, 'udp.port==443'),
            'port53_packets_in_capture': count(pcap, 'udp.port==53 || tcp.port==53'),
            'audit_bridge_pcap': os.path.basename(audit), 'audit_bridge_sha256': sha256(audit),
            'audit_bridge_resolver_tcp': count(audit, f'ip.addr=={ip} && tcp'),
            'audit_bridge_quic': count(audit, 'udp.port==443'),
            'audit_bridge_port53': count(audit, 'udp.port==53 || tcp.port==53'),
            'collected_utc': datetime.now(timezone.utc).isoformat()}
    json.dump(meta, open(os.path.join(OUT, f'session_{base}.json'), 'w'), indent=1)
    vm(f'del /q C:\\doh_audit\\out\\{base}.pcapng')   # keep log/done/blocks in the VM; pcap is on the host
    print(json.dumps({k: meta[k] for k in ('session_id', 'generator_rc', 'resolver_tcp_packets', 'resolver_quic_packets',
                                           'port53_packets_in_capture', 'audit_bridge_port53', 'audit_bridge_quic')}), flush=True)


if __name__ == '__main__':
    main()
