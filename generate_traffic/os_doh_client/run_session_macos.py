"""
run_session_macos.py: one independent Probe-5 replication session on the macOS OS-level DoH
client (revision round, Nov 2026). No sudo needed: requires ChmodBPF (access_bpf group) and
exactly one DoH profile from profiles/DoH-R3-*.mobileconfig installed.

Steps
  1. pre-check: resolve random names for ~6 s while capturing; the resolver is identified
     from the traffic itself (1.1.1.1 / 8.8.8.8 / 9.9.9.9), and the session aborts if no
     DoH traffic is seen or any plaintext port-53 query leaks;
  2. start dumpcap on the egress interface, filtered to the detected resolver + port 53;
  3. run os_doh_experiment.py with a per-session seed (distinct domain lists and block order);
  4. wait 70 s for the last flow to idle out (> 65 s exporter timeout), stop capture;
  5. write session_<stamp>.json: host, OS build, resolver, seed, timing, pcap SHA-256,
     port-53 leak count.

Usage: python3 run_session_macos.py [--blocks 8 --block-seconds 150 --gap-seconds 200] [--pilot]
"""
import argparse, hashlib, json, os, platform, random, string, socket, subprocess, sys, time
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, '..', '..', '..'))
OUTDIR = os.path.join(ROOT, 'Code/data/csv_from_pcap/os_doh_client/macos/pcap')
PY = os.path.join(ROOT, '.venv/bin/python3')
RESOLVERS = {'1.1.1.1': 'cloudflare', '8.8.8.8': 'google', '9.9.9.9': 'quad9'}


def sh(cmd):
    return subprocess.run(cmd, capture_output=True, text=True).stdout.strip()


def iface():
    for l in sh(['route', '-n', 'get', '1.1.1.1']).splitlines():
        if 'interface:' in l:
            return l.split()[-1]
    return 'en0'


def count(pcap, dfilter):
    out = sh(['tshark', '-r', pcap, '-Y', dfilter, '-T', 'fields', '-e', 'frame.number'])
    return len(out.splitlines()) if out else 0


def precheck(ifc, tmp):
    filt = 'port 53 or ' + ' or '.join(f'host {ip}' for ip in RESOLVERS)
    p = subprocess.Popen(['dumpcap', '-q', '-i', ifc, '-a', 'duration:8', '-f', filt, '-w', tmp],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(1.5)
    for _ in range(12):
        n = ''.join(random.choices(string.ascii_lowercase, k=14)) + '.com'
        try: socket.getaddrinfo(n, 443)
        except Exception: pass
    p.wait()
    hits = {ip: count(tmp, f'ip.addr=={ip} && tcp') for ip in RESOLVERS}
    leak = count(tmp, 'udp.port==53 || tcp.port==53')
    quic = {ip: count(tmp, f'ip.addr=={ip} && udp.port==443') for ip in RESOLVERS}
    os.remove(tmp)
    return hits, leak, quic


def sha256(p):
    h = hashlib.sha256()
    with open(p, 'rb') as f:
        for b in iter(lambda: f.read(1 << 20), b''): h.update(b)
    return h.hexdigest()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--blocks', type=int, default=8)
    ap.add_argument('--block-seconds', type=int, default=150)
    ap.add_argument('--gap-seconds', type=int, default=200)  # pilot: 80 s let background DNS bridge blocks
    ap.add_argument('--pilot', action='store_true', help='2+2 blocks of 45 s, 70 s gaps; output tagged pilot')
    a = ap.parse_args()
    if a.pilot:
        a.blocks, a.block_seconds, a.gap_seconds = 2, 45, 70
    os.makedirs(OUTDIR, exist_ok=True)
    import fcntl
    global _LOCK   # one session at a time: a second invocation exits immediately
    _LOCK = open(os.path.join(OUTDIR, '.session.lock'), 'w')
    try:
        fcntl.flock(_LOCK, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        print('another session is running; exiting', file=sys.stderr); sys.exit(3)
    stamp = datetime.now().strftime('%Y%m%d_%H%M%S')
    tag = 'pilot_' if a.pilot else ''
    ifc = iface()

    hits, leak, quic = precheck(ifc, os.path.join(OUTDIR, f'.precheck_{stamp}.pcapng'))
    # macOS may run DoH over HTTP/3 (QUIC); pf cannot block it (user-space stack). Record such sessions,
    # tagged, as a separate stratum; the TCP/HTTP-2 analysis excludes them (see README_QUIC.md).
    active = [ip for ip in RESOLVERS if hits[ip] + quic[ip] > 0]
    if len(active) != 1 or leak:
        print(f'ABORT precheck: resolver hits={hits} port53={leak}', file=sys.stderr); sys.exit(2)
    ip = active[0]; res = RESOLVERS[ip]
    transport = 'quic' if quic[ip] and not hits[ip] else ('mixed' if quic[ip] else 'tcp')
    print(f'precheck transport={transport} tcp={hits[ip]} quic={quic[ip]}', flush=True)
    seed = int(stamp.replace('_', '')) % 2_000_000_011   # distinct per session, recorded
    base = f'{tag}macos_{res}_{stamp}'
    pcap = os.path.join(OUTDIR, base + '.pcapng')
    print(f'[{stamp}] resolver={res} ({ip}) iface={ifc} seed={seed} -> {pcap}', flush=True)

    cap = subprocess.Popen(['dumpcap', '-q', '-i', ifc, '-f', f'host {ip} or port 53', '-w', pcap],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(3)
    t0 = datetime.now(timezone.utc).isoformat()
    gen_out = os.path.join(OUTDIR, base + '_gen')
    rc = subprocess.run([PY, os.path.join(HERE, 'os_doh_experiment.py'), '--blocks', str(a.blocks),
                         '--block-seconds', str(a.block_seconds), '--gap-seconds', str(a.gap_seconds),
                         '--seed', str(seed), '--out', gen_out]).returncode
    time.sleep(70)
    cap.terminate(); cap.wait()
    blocks = [f for f in os.listdir(gen_out) if f.startswith('blocks_')] if os.path.isdir(gen_out) else []
    meta = {'session_id': base, 'resolver': res, 'resolver_ip': ip, 'seed': seed, 'pilot': a.pilot,
            'generator_rc': rc, 'started_utc': t0, 'finished_utc': datetime.now(timezone.utc).isoformat(),
            'host': socket.gethostname(), 'os': platform.mac_ver()[0], 'os_build': sh(['sw_vers', '-buildVersion']),
            'iface': ifc, 'pcap': os.path.basename(pcap), 'pcap_sha256': sha256(pcap),
            'blocks_json': os.path.join(os.path.basename(gen_out), blocks[0]) if blocks else None,
            'port53_packets_in_capture': count(pcap, 'udp.port==53 || tcp.port==53'),
            'resolver_tcp_packets': count(pcap, f'ip.addr=={ip} && tcp'),
            'resolver_quic_packets': count(pcap, f'ip.addr=={ip} && udp.port==443'), 'precheck_hits': hits,
            'precheck_quic': quic, 'precheck_transport': transport}
    json.dump(meta, open(os.path.join(OUTDIR, f'session_{base}.json'), 'w'), indent=1)
    print(json.dumps({k: meta[k] for k in ('session_id', 'generator_rc', 'port53_packets_in_capture',
                                           'resolver_tcp_packets', 'resolver_quic_packets')}), flush=True)


if __name__ == '__main__':
    main()
