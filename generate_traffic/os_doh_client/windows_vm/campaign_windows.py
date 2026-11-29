"""
Windows VM campaign: rotate resolvers (cloudflare -> google -> quad9 -> ...) so each resolver is sampled
at different times of day, until each has TARGET complete sessions (generator rc 0, no QUIC, no port 53).
After each session a de-duplicated copy of the pktmon capture is written next to it (editcap -D 8;
pktmon logs each packet once per stack component, 4 copies). Stop: create logs/STOP (after current session).
"""
import glob, json, os, subprocess, sys, time
HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.abspath(os.path.join(HERE, '..', '..', '..', '..', 'Code', 'data', 'csv_from_pcap', 'os_doh_client', 'windows', 'pcap'))
TARGET, ORDER = 6, ['cloudflare', 'google', 'quad9']


IPS = {'cloudflare': '1.1.1.1', 'google': '8.8.8.8', 'quad9': '9.9.9.9'}
# Port-53 queries for a DoH endpoint name are Chromium/WebView2 (SearchHost) bootstrapping its own Secure
# DNS, not the OS stub falling back; QUIC only matters when it goes to the resolver IP (OS DoH over HTTP/3).
BOOTSTRAP = {'chrome.cloudflare-dns.com', 'cloudflare-dns.com', 'dns.google', 'dns.quad9.net', 'dns.google.com'}
# A leak is a GENERATOR name sent in plaintext (exact match to the generator's input universe: Tranco top 20k
# + the DGA lists). Other port-53 names (e.g. www.bing.com, edge.microsoft.com) come from WebView2's own
# resolver (SearchHost), not from the OS DoH client, and are recorded but do not invalidate a session.
WS = os.path.abspath(os.path.join(HERE, '..', 'win_share', 'data'))


def universe():
    u = set()
    for l in open(os.path.join(WS, 'tranco_KJYKW.csv')):
        if ',' in l: u.add(l.strip().split(',')[1].lower())
    for f in glob.glob(os.path.join(WS, '*.txt')):
        u |= {l.strip().lower().rstrip('.') for l in open(f) if l.strip()}
    return u


U = universe()
sys.path.insert(0, os.path.abspath(os.path.join(HERE, '..', 'win_share')))


def session_names(m):
    """exact names this session's generator looked up (same seed and selection as os_doh_experiment_windows)"""
    import random, os_doh_experiment_windows as G
    b = json.load(open(os.path.join(OUT, m['blocks_json']))); a = b['args']
    benign, dga = G.load_lists(a['seed']); fams = list(dga)
    per = int(a['block_seconds'] / a['cadence'][0]) + 50; bi, di, out = 0, {f: 0 for f in fams}, set()
    for k, lab in enumerate(b['order']):
        if lab == 'benign': out |= set(benign[bi:bi + per]); bi += per
        else: f = fams[k % len(fams)]; out |= set(dga[f][di[f]:di[f] + per]); di[f] += per
    return {n.lower().rstrip('.') for n in out}


def tsf(pcap, flt, fields):
    out = subprocess.run(['tshark', '-r', pcap, '-Y', flt, '-T', 'fields'] + sum([['-e', f] for f in fields], []),
                         capture_output=True, text=True).stdout
    return [l.split('\t') for l in out.splitlines() if l.strip()]


def in_blocks(m, aud, S):
    B = json.load(open(os.path.join(OUT, m['blocks_json'])))['blocks']
    hits = set()
    for p in (os.path.join(OUT, m['pcap']), aud):
        for t, n in tsf(p, 'dns.flags.response==0', ['frame.time_epoch', 'dns.qry.name']):
            if n.lower().rstrip('.') in S and any(b['t_start'] <= float(t) <= b['t_end'] + 5 for b in B): hits.add(n)
    return sorted(hits)


def leakcheck(js):
    """per-session leak check, cached next to the session json (session json itself is never modified)"""
    lc = js.replace('.json', '.leakcheck.json')
    if os.path.exists(lc): return json.load(open(lc))
    m = json.load(open(js)); ip = IPS[m['resolver']]; d = os.path.dirname(js)
    aud = os.path.join(d, '..', 'audit_bridge', m['audit_bridge_pcap'])
    names = sorted({r[0] for r in tsf(os.path.join(d, m['pcap']), 'dns.flags.response==0', ['dns.qry.name'])}
                   | {r[0] for r in tsf(aud, 'dns.flags.response==0', ['dns.qry.name'])})
    r = {'criterion': 'v5: leak = a name looked up by THIS session generator, sent in plaintext DURING a block (+5 s); QUIC to resolver <= 1% of resolver TCP (as macOS)', 'port53_query_names': names,
         'port53_non_bootstrap': [n for n in names if n not in BOOTSTRAP],
         'port53_generator_names': [n for n in names if n.lower().rstrip('.') in U],
         'port53_session_generator_names': [n for n in names if n.lower().rstrip('.') in session_names(m)],
         'port53_generator_names_in_blocks': in_blocks(m, aud, session_names(m)),
         'audit_quic_to_resolver': len(tsf(aud, f'udp.port==443 && ip.addr=={ip}', ['frame.number'])),
         'audit_quic_other_dst': sorted({r[0] for r in tsf(aud, f'udp.port==443 && ip.src==192.168.64.3', ['ip.dst'])})}
    r['good'] = (m.get('generator_rc') == 0 and m.get('resolver_quic_packets', 0) <= 0.01 * m.get('resolver_tcp_packets', 0)
                 and not r['port53_generator_names_in_blocks']
                 and r['audit_quic_to_resolver'] <= 0.01 * m.get('audit_bridge_resolver_tcp', 0))
    json.dump(r, open(lc, 'w'), indent=1)
    return r


def good(res):
    return sum(leakcheck(f)['good'] for f in glob.glob(f'{OUT}/session_win_{res}_*[0-9].json'))


def dedup():
    for p in glob.glob(f'{OUT}/win_*.pcapng'):
        if p.endswith('_dedup.pcapng'): continue
        d = p[:-7] + '_dedup.pcapng'
        if not os.path.exists(d): subprocess.run(['editcap', '-D', '8', p, d], capture_output=True)


fails, i = 0, int(sys.argv[1]) if len(sys.argv) > 1 else 0
while not os.path.exists(os.path.join(HERE, 'logs', 'STOP')):
    todo = [r for r in ORDER if good(r) < TARGET]
    if not todo: print('campaign complete', {r: good(r) for r in ORDER}, flush=True); break
    res = todo[i % len(todo)]
    print(f'=== {time.strftime("%Y-%m-%d %H:%M:%S")} start {res} (have {good(res)})', flush=True)
    rc = subprocess.run([sys.executable, os.path.join(HERE, 'run_session_windows.py'), '--resolver', res]).returncode
    print(f'=== {time.strftime("%Y-%m-%d %H:%M:%S")} exit {rc}', flush=True)
    dedup()
    if rc == 0: fails = 0; i += 1; time.sleep(600)
    else:
        fails += 1
        if fails >= 5: print('5 consecutive failures; stopping', flush=True); break
        time.sleep(300)
else:
    print('STOP file found', flush=True)
