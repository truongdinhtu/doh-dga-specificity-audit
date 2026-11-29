"""
Process every finished (non-pilot) macOS Probe-5 replication session that has not been processed yet:
  1. Tranalyzer2 L7 export (same image/config as the generated dataset), --network none;
  2. DoHlyzer (isolated image, read-only code + pcaps, --network none) for the R1.4 detector;
  3. plaintext-DNS audit: every port-53 query name, and whether any experiment domain leaked;
  4. block labelling by overlap: a flow takes the label of the single block its [first, last] packet
     interval overlaps; flows overlapping no block are background-only (excluded); flows overlapping
     blocks of different labels are label-contaminated (excluded from label-pure estimates).
Writes macos/processed/<session>_flows.csv and appends a row to macos/processed/summary.csv.
Requires the podman machine to be running.
"""
import glob, json, os, subprocess, sys
import numpy as np, pandas as pd

ROOT = '/Users/tutruong/Desktop/Paper03-DNS-over-HTTPS'
M = f'{ROOT}/Code/data/csv_from_pcap/os_doh_client/macos'
E = f'{ROOT}/Code/data/external_mitsuhashi'
T2SRC = f'{ROOT}/Artifact_IEEEAccess/tranalyzer/sources'
PROC = f'{M}/processed'; os.makedirs(PROC, exist_ok=True); os.makedirs(f'{E}/dohlyzer_out/macos', exist_ok=True)


def run(cmd):
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode: print(r.stdout[-2000:], r.stderr[-2000:], file=sys.stderr)
    return r.returncode


def tranalyzer(sid):
    out = f'{M}/tranalyzer/{sid}_L7.csv'
    if os.path.exists(out): return out
    stage = f'{M}/t2_in_{sid}'; os.makedirs(stage, exist_ok=True)
    os.link(f'{M}/pcap/{sid}.pcapng', f'{stage}/{sid}.pcapng') if not os.path.exists(f'{stage}/{sid}.pcapng') else None
    run(['podman', 'run', '--rm', '--network', 'none', '-v', f'{stage}:/data:ro', '-v', f'{M}/tranalyzer:/result',
         '-v', f'{T2SRC}:/sources:ro', 'localhost/tranalyzer-doh', 'bash', '/sources/export_L7.sh'])
    os.remove(f'{stage}/{sid}.pcapng'); os.rmdir(stage)
    return out


def dohlyzer(sid):
    out = f'{E}/dohlyzer_out/macos/{sid}.csv'
    if os.path.exists(out) and os.path.getsize(out) > 0: return out
    with open(f'{E}/dohlyzer_out/macos/{sid}.log', 'w') as log:
        subprocess.run(['podman', 'run', '--rm', '--network', 'none', '--memory', '1g',
                        '-v', f'{E}/tools_DoHlyzer:/opt/dohlyzer:ro', '-v', f'{M}/pcap:/pcap:ro',
                        '-v', f'{E}/dohlyzer_out/macos:/out:rw', 'dohlyzer-isolated:1',
                        'python', '-m', 'meter.dohlyzer', '-f', f'/pcap/{sid}.pcapng', '-c', f'/out/{sid}.csv'],
                       stdout=log, stderr=log)
    return out


def dns_audit(sid, blocks):
    q = subprocess.run(['tshark', '-r', f'{M}/pcap/{sid}.pcapng', '-Y', 'dns.flags.response==0', '-T', 'fields',
                        '-e', 'dns.qry.name'], capture_output=True, text=True).stdout.split()
    names = sorted(set(q))
    # experiment domains are the generator's inputs; reload them via the blocks' seed is overkill:
    # flag any plaintext name that is not an OS/system lookup pattern
    system = ('_dns-sd._udp', '_dns.resolver.arpa', 'dns.google', 'mask.icloud.com', 'mask.apple-dns.net',
              'local', 'in-addr.arpa', 'ip6.arpa', 'deb.debian.org', 'apple.com', 'icloud.com')
    suspicious = [n for n in names if not any(s in n for s in system)]
    return len(q), names, suspicious


def label(sid, t2csv, blocks, ip):
    df = pd.read_csv(t2csv, sep='\t'); df.columns = [c.lstrip('%') for c in df.columns]
    a = df[df.dir == 'A'].set_index('flowInd'); b = df[df.dir == 'B'].set_index('flowInd')
    i = a.index.intersection(b.index); a, b = a.loc[i], b.loc[i]
    f = pd.DataFrame({'flowInd': i, 't0': np.minimum(a.timeFirst, b.timeFirst), 't1': np.maximum(a.timeLast, b.timeLast),
                      'dstIP': a.dstIP, 'dstPort': a.dstPort, 'pkts_ab': a.pktsSnt, 'pkts_ba': b.pktsSnt,
                      'L7_ab': a.l7BytesSnt, 'L7_ba': b.l7BytesSnt})
    f['l4Proto'] = a.l4Proto.values if 'l4Proto' in a else 6
    f = f[(f.dstPort == 443) & (f.dstIP == ip) & (f.l4Proto == 6)].reset_index(drop=True)   # TCP (HTTP/2) only
    lab = lambda l: 'benign' if l == 'benign' else 'dga'
    ov = [[k for k, x in enumerate(blocks) if min(t1, x['t_end']) - max(t0, x['t_start']) > 0] for t0, t1 in zip(f.t0, f.t1)]
    f['blocks'] = [';'.join(map(str, o)) for o in ov]
    f['label'] = [lab(blocks[o[0]]['label']) if o and len({lab(blocks[k]['label']) for k in o}) == 1 else
                  ('background' if not o else 'contaminated') for o in ov]
    f['block'] = [f'{sid}_{o[0]}' if o else '' for o in ov]
    f['overlap_s'] = [sum(max(0, min(t1, blocks[k]['t_end']) - max(t0, blocks[k]['t_start'])) for k in o)
                      for o, t0, t1 in zip(ov, f.t0, f.t1)]
    f['session'] = sid
    return f


if __name__ == '__main__':
    done = set(pd.read_csv(f'{PROC}/summary.csv').session) if os.path.exists(f'{PROC}/summary.csv') else set()
    for meta in sorted(glob.glob(f'{M}/pcap/session_macos_*.json')):
        m = json.load(open(meta)); sid = m['session_id']
        if sid in done or m.get('generator_rc') != 0: continue
        excl = set(pd.read_csv(f'{PROC}/excluded.csv').session) if os.path.exists(f'{PROC}/excluded.csv') else set()
        if sid in excl: continue
        cnt = lambda flt: len(subprocess.run(['tshark', '-r', f'{M}/pcap/{sid}.pcapng', '-Y', flt, '-T', 'fields', '-e',
                                              'frame.number'], capture_output=True, text=True).stdout.split())
        q = m.get('resolver_quic_packets', cnt(f'ip.addr=={m["resolver_ip"]} && udp.port==443'))
        t = m.get('resolver_tcp_packets') or cnt(f'ip.addr=={m["resolver_ip"]} && tcp')
        if q > 0.01 * (q + t):   # DoH over HTTP/3: transport differs from the TCP/HTTP-2 original -> excluded
            pd.DataFrame([{'session': sid, 'reason': 'DoH over QUIC (HTTP/3)', 'quic_pkts': q, 'tcp_pkts': t}]).to_csv(
                f'{PROC}/excluded.csv', mode='a', header=not os.path.exists(f'{PROC}/excluded.csv'), index=False)
            print(f'EXCLUDED {sid}: quic={q} tcp={t}', flush=True); continue
        blocks = json.load(open(f'{M}/pcap/{m["blocks_json"]}'))['blocks']
        t2 = tranalyzer(sid); dl = dohlyzer(sid)
        n53, names, susp = dns_audit(sid, blocks)
        f = label(sid, t2, blocks, m['resolver_ip']); f.to_csv(f'{PROC}/{sid}_flows.csv', index=False)
        c = f.label.value_counts().to_dict()
        gaps = [blocks[k + 1]['t_start'] - blocks[k]['t_end'] for k in range(len(blocks) - 1)]
        row = {'session': sid, 'resolver': m['resolver'], 'started_utc': m['started_utc'], 'seed': m['seed'],
               'n_flows': len(f), 'benign': c.get('benign', 0), 'dga': c.get('dga', 0),
               'background': c.get('background', 0), 'contaminated': c.get('contaminated', 0),
               'benign_blocks_covered': f[f.label == 'benign'].block.nunique(),
               'dga_blocks_covered': f[f.label == 'dga'].block.nunique(),
               'min_gap_s': round(min(gaps)), 'port53_queries': n53, 'plaintext_names_not_system': ';'.join(susp),
               'dohlyzer_rows': max(0, sum(1 for _ in open(dl)) - 1) if os.path.exists(dl) else 0}
        pd.DataFrame([row]).to_csv(f'{PROC}/summary.csv', mode='a', header=not os.path.exists(f'{PROC}/summary.csv'), index=False)
        print(json.dumps(row), flush=True)
