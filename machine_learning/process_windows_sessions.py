"""
Probe-5 replication, Windows OS-level DoH client (UTM VM, revision round). Processes every finished,
non-pilot session that passed the campaign leak check, plus the three original Windows sessions, all from
DE-DUPLICATED pcaps (pktmon logs each packet 4x; see windows_dedup_check.py):
  1. Tranalyzer2 L7 export (same image/config as the generated dataset), --network none;
  2. DoHlyzer (isolated image, read-only code + pcaps, --network none) for the Mitsuhashi detector;
  3. plaintext-DNS audit (port-53 query names);
  4. TLS-client attribution: the VM's search box (SearchHost.exe) hosts WebView2/Chromium, which runs its own
     Secure DNS; with Google/Quad9 its endpoint (dns.google / dns.quad9.net) is the SAME resolver IP as the OS
     client. Windows' DoH client (Schannel) sends no GREASE values in its ClientHello; Chromium always does.
     Flows whose ClientHello carries GREASE are tagged tls_client='chromium' and excluded from the labelled set;
     continuation flows of a long-lived connection inherit its handshake; flows with no ClientHello in the
     capture (connection opened before capture start) are tagged 'unknown' and kept;
  5. block labelling by overlap (process_macos_sessions.label).
Writes windows/processed/<session>_flows.csv (Tranalyzer, Model-B) and <session>_dohlyzer.csv (DoHlyzer
rows with tls_client), and appends to windows/processed/summary.csv. Requires the podman machine.
"""
import glob, json, os, subprocess, sys
import numpy as np, pandas as pd
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from process_macos_sessions import label

ROOT = '/Users/tutruong/Desktop/Paper03-DNS-over-HTTPS'
OS_ = f'{ROOT}/Code/data/csv_from_pcap/os_doh_client'
W = f'{OS_}/windows'
E = f'{ROOT}/Code/data/external_mitsuhashi'
T2SRC = f'{ROOT}/Artifact_IEEEAccess/tranalyzer/sources'
PROC, T2, DL = f'{W}/processed', f'{W}/tranalyzer', f'{E}/dohlyzer_out/windows_new'
for d in (PROC, T2, DL): os.makedirs(d, exist_ok=True)
IPS = {'cloudflare': '1.1.1.1', 'google': '8.8.8.8', 'quad9': '9.9.9.9'}
# original sessions (Sept 2026): id, resolver, dedup pcap, dedup tranalyzer, dedup dohlyzer, blocks json
ORIG = [(f'win_{r}_1', r, f'{OS_}/pcap_dedup/{c}.pcapng', f'{OS_}/tranalyzer_dedup/{c}_L7.csv',
         f'{E}/dohlyzer_out/windows_dedup/{c}.csv', f'{OS_}/pcap/{b}.json')
        for r, c, b in (('cloudflare', 'doh_capture_20260920_014023', 'blocks_20260920_024034'),
                        ('google', 'doh_capture_20260920_195435_google', 'blocks_20260920_205445'),
                        ('quad9', 'doh_capture_20260921_211840', 'blocks_20260921_221858'))]


def run(cmd, log=None):
    r = subprocess.run(cmd, capture_output=True, text=True)
    if log: open(log, 'w').write(r.stdout + r.stderr)
    if r.returncode: print(r.stdout[-1500:], r.stderr[-1500:], file=sys.stderr)
    return r.returncode


def tshark(pcap, flt, fields):
    out = subprocess.run(['tshark', '-r', pcap, '-Y', flt, '-T', 'fields'] + sum([['-e', f] for f in fields], []),
                         capture_output=True, text=True).stdout
    return [l.split('\t') for l in out.splitlines() if l.strip()]


def tranalyzer(sid, pcap):
    out = f'{T2}/{sid}_L7.csv'
    if os.path.exists(out): return out
    stage = f'{W}/t2_in_{sid}'; os.makedirs(stage, exist_ok=True); os.link(pcap, f'{stage}/{sid}.pcapng')
    run(['podman', 'run', '--rm', '--network', 'none', '-v', f'{stage}:/data:ro', '-v', f'{T2}:/result',
         '-v', f'{T2SRC}:/sources:ro', 'localhost/tranalyzer-doh', 'bash', '/sources/export_L7.sh'])
    os.remove(f'{stage}/{sid}.pcapng'); os.rmdir(stage)
    return out


def dohlyzer(sid, pcap):
    out = f'{DL}/{sid}.csv'
    if os.path.exists(out) and os.path.getsize(out) > 0: return out
    run(['podman', 'run', '--rm', '--network', 'none', '--memory', '1g', '-v', f'{E}/tools_DoHlyzer:/opt/dohlyzer:ro',
         '-v', f'{os.path.dirname(pcap)}:/pcap:ro', '-v', f'{DL}:/out:rw', 'dohlyzer-isolated:1',
         'python', '-m', 'meter.dohlyzer', '-f', f'/pcap/{os.path.basename(pcap)}', '-c', f'/out/{sid}.csv'],
        log=f'{DL}/{sid}.log')
    return out


def client_hellos(pcap, ip):
    """(client port, epoch, 'chromium'|'schannel') for every TCP ClientHello to the resolver"""
    rows = tshark(pcap, f'tls.handshake.type==1 && ip.dst=={ip} && tcp', ['tcp.srcport', 'frame.time_epoch',
                                                                          'tls.handshake.ciphersuite'])
    grease = lambda cs: any(len(x) == 6 and x[2] == x[4] and x[3] == x[5] == 'a' for x in cs.lower().split(','))
    return pd.DataFrame([(int(p), float(t), 'chromium' if grease(cs) else 'schannel') for p, t, cs in rows],
                        columns=['port', 't', 'client'])


def attribute(ports, t0, t1, ch):
    out = []
    for p, a, b in zip(ports, t0, t1):
        # latest ClientHello on this client port before the flow ends: Tranalyzer splits long-lived TCP
        # connections (flow timeout), so continuation flows inherit the handshake of their connection
        m = ch[(ch.port == p) & (ch.t <= b + 1)]
        out.append(m.sort_values('t').client.iloc[-1] if len(m) else 'unknown')
    return out


def process(sid, res, pcap, t2csv, dlcsv, blocks):
    ip = IPS[res]; ch = client_hellos(pcap, ip)
    f = label(sid, t2csv, blocks, ip)
    df = pd.read_csv(t2csv, sep='\t'); df.columns = [c.lstrip('%') for c in df.columns]
    sp = df[df.dir == 'A'].set_index('flowInd').srcPort
    f['srcPort'] = sp.reindex(f.flowInd).values
    f['tls_client'] = attribute(f.srcPort, f.t0, f.t1, ch)
    f['label_raw'] = f.label
    f.loc[f.tls_client == 'chromium', 'label'] = 'chromium_excluded'
    f.to_csv(f'{PROC}/{sid}_flows.csv', index=False)
    n_dl = 0
    if os.path.exists(dlcsv) and os.path.getsize(dlcsv) > 0:
        d = pd.read_csv(dlcsv)
        d = d[((d.DestinationIP == ip) | (d.SourceIP == ip))].copy()
        cp = np.where(d.DestinationPort == 443, d.SourcePort, d.DestinationPort)
        t0 = pd.to_datetime(d.TimeStamp).dt.tz_localize('UTC').astype('int64').values / 1e9
        d['tls_client'] = attribute(cp, t0 - 1, t0 + d.Duration.values + 1, ch)
        d.to_csv(f'{PROC}/{sid}_dohlyzer.csv', index=False); n_dl = len(d)
    q = [r[0] for r in tshark(pcap, 'dns.flags.response==0', ['dns.qry.name'])]
    c = f.label_raw.value_counts().to_dict(); lab = f[f.label.isin(['benign', 'dga'])]
    row = {'session': sid, 'resolver': res, 'n_flows': len(f), 'benign': int((f.label == 'benign').sum()),
           'dga': int((f.label == 'dga').sum()), 'background': c.get('background', 0),
           'contaminated': c.get('contaminated', 0), 'chromium_excluded': int((f.label == 'chromium_excluded').sum()),
           'chromium_in_blocks': int(((f.tls_client == 'chromium') & f.label_raw.isin(['benign', 'dga'])).sum()),
           'tls_unknown_labelled': int((lab.tls_client == 'unknown').sum()),
           'client_hellos_schannel': int((ch.client == 'schannel').sum()), 'client_hellos_chromium': int((ch.client == 'chromium').sum()),
           'benign_blocks_covered': lab[lab.label == 'benign'].block.nunique(), 'dga_blocks_covered': lab[lab.label == 'dga'].block.nunique(),
           'port53_queries': len(q), 'port53_names': ';'.join(sorted(set(q))), 'dohlyzer_rows': n_dl}
    return row


if __name__ == '__main__':
    done = set(pd.read_csv(f'{PROC}/summary.csv').session) if os.path.exists(f'{PROC}/summary.csv') else set()
    todo = [o for o in ORIG if o[0] not in done]
    for js in sorted(glob.glob(f'{W}/pcap/session_win_*[0-9].json')):
        m = json.load(open(js)); sid = m['session_id']; lc = js.replace('.json', '.leakcheck.json')
        if sid in done or not os.path.exists(lc) or not json.load(open(lc))['good']: continue
        pcap = f'{W}/pcap/{sid}_dedup.pcapng'
        if not os.path.exists(pcap): print('no dedup pcap', sid, file=sys.stderr); continue
        todo.append((sid, m['resolver'], pcap, None, None, f'{W}/pcap/{m["blocks_json"]}'))
    for sid, res, pcap, t2csv, dlcsv, bj in todo:
        t2csv = t2csv or tranalyzer(sid, pcap); dlcsv = dlcsv or dohlyzer(sid, pcap)
        row = process(sid, res, pcap, t2csv, dlcsv, json.load(open(bj))['blocks'])
        pd.DataFrame([row]).to_csv(f'{PROC}/summary.csv', mode='a', header=not os.path.exists(f'{PROC}/summary.csv'), index=False)
        print(json.dumps(row), flush=True)
