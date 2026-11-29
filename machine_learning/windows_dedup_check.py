"""
Integrity check found during the revision (16/11/2026): the original Windows Probe-5 captures were taken
with pktmon, which logs every packet once per network-stack component it traverses. Each packet appears
4 times in the exported pcapng (byte-identical copies, microseconds apart): 81,548 -> 20,387 packets
for the Cloudflare session after `editcap -D 8`. A host-side capture of a new session on the VM's
virtual link confirms the de-duplicated count (1,912 vs 1,894 in the pilot).

Effects: per-packet averages and ratios are unchanged (bytes/packet, packet and byte asymmetry), but
packet rates are inflated 4x (Model-B: mean_pps_ab, mean_pps_ba) and inter-arrival statistics gain
near-zero gaps (Mitsuhashi/DoHlyzer timing features).

This script re-extracts the three original Windows sessions from de-duplicated copies (originals are
not modified) and re-scores them with Model-B (overlap rule) and the reproduced Mitsuhashi stage 2,
side by side with the duplicated originals.
Outputs: os_doh_client/pcap_dedup/, tranalyzer_dedup/, external_mitsuhashi/dohlyzer_out/windows_dedup/,
         os_doh_client/windows_dedup_check.csv
"""
import json, os, subprocess, sys
import numpy as np, pandas as pd
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from process_macos_sessions import label
from modelB_on_macos_sessions import build, fit, boot, DATA

ROOT = '/Users/tutruong/Desktop/Paper03-DNS-over-HTTPS'
OS_ = f'{ROOT}/Code/data/csv_from_pcap/os_doh_client'
E = f'{ROOT}/Code/data/external_mitsuhashi'
T2SRC = f'{ROOT}/Artifact_IEEEAccess/tranalyzer/sources'
DD, T2D, DLD = f'{OS_}/pcap_dedup', f'{OS_}/tranalyzer_dedup', f'{E}/dohlyzer_out/windows_dedup'
W = [('win_cloudflare_1', '1.1.1.1', 'doh_capture_20260920_014023', 'blocks_20260920_024034'),
     ('win_google_1', '8.8.8.8', 'doh_capture_20260920_195435_google', 'blocks_20260920_205445'),
     ('win_quad9_1', '9.9.9.9', 'doh_capture_20260921_211840', 'blocks_20260921_221858')]
for d in (DD, T2D, DLD): os.makedirs(d, exist_ok=True)


def run(cmd):
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode: print(r.stderr[-1500:], file=sys.stderr)
    return r


def extract(cap):
    src, dd = f'{OS_}/pcap/{cap}.pcapng', f'{DD}/{cap}.pcapng'
    if not os.path.exists(dd): run(['editcap', '-D', '8', src, dd])
    if not os.path.exists(f'{T2D}/{cap}_L7.csv'):
        stage = f'{OS_}/t2_in_dedup_{cap}'; os.makedirs(stage, exist_ok=True); os.link(dd, f'{stage}/{cap}.pcapng')
        run(['podman', 'run', '--rm', '--network', 'none', '-v', f'{stage}:/data:ro', '-v', f'{T2D}:/result',
             '-v', f'{T2SRC}:/sources:ro', 'localhost/tranalyzer-doh', 'bash', '/sources/export_L7.sh'])
        os.remove(f'{stage}/{cap}.pcapng'); os.rmdir(stage)
    if not os.path.exists(f'{DLD}/{cap}.csv'):
        run(['podman', 'run', '--rm', '--network', 'none', '--memory', '1g', '-v', f'{E}/tools_DoHlyzer:/opt/dohlyzer:ro',
             '-v', f'{DD}:/pcap:ro', '-v', f'{DLD}:/out:rw', 'dohlyzer-isolated:1',
             'python', '-m', 'meter.dohlyzer', '-f', f'/pcap/{cap}.pcapng', '-c', f'/out/{cap}.csv'])


def mitsu_model():
    from catboost import CatBoostClassifier
    META = ['SourceIP', 'DestinationIP', 'SourcePort', 'DestinationPort', 'TimeStamp', 'Label', 'DoH', 'Duration']
    l2 = pd.read_csv(f'{E}/combined/l2-total-malware.csv'); F = [c for c in l2.columns if c not in META]
    m = CatBoostClassifier(depth=14, l2_leaf_reg=1, random_seed=0, verbose=0, thread_count=-1)
    m.fit(l2[F].replace([np.inf, -np.inf], np.nan).fillna(0).values, (l2.Label == 'Malicious').astype(int).values)
    return m, F


def mitsu_label(csv, B):
    """first-packet block rule, as stage2_on_os_client.py"""
    f = pd.read_csv(csv); f = f[f.DoH == True].copy() if 'DoH' in f else f
    t = pd.to_datetime(f.TimeStamp).dt.tz_localize('UTC').astype('int64') / 1e9
    lab = []
    for x in t:
        k = [i for i, b in enumerate(B) if b['t_start'] <= x < b['t_end']]
        lab.append(('benign' if B[k[0]]['label'] == 'benign' else 'dga') if k else 'gap')
    f['label'] = lab
    return f[f.label != 'gap']


if __name__ == '__main__':
    for _, _, cap, _ in W: extract(cap)
    d = pd.read_csv(f'{DATA}/s2_mdoh.csv')
    P, _ = fit(pd.concat([d[d.p_type == 'browser'], d[d.mdoh == 1]], ignore_index=True))
    M, F = mitsu_model()
    rows = []
    for sid, ip, cap, bj in W:
        B = json.load(open(f'{OS_}/pcap/{bj}.json'))['blocks']
        for ver, t2, dl in (('original_4x', f'{OS_}/tranalyzer/{cap}_L7.csv', f'{E}/dohlyzer_out/windows/{cap}.csv'),
                            ('dedup', f'{T2D}/{cap}_L7.csv', f'{DLD}/{cap}.csv')):
            f = build(label(sid, t2, B, ip)); f = f[f.label.isin(['benign', 'dga'])].copy(); f['p'] = P(f).astype(int)
            r = {'session': sid, 'version': ver}
            for cls, k in (('benign', 'FPR'), ('dga', 'recall')):
                g = f[f.label == cls]; r[f'B_{k}'] = round(float(g.p.mean()), 3); r[f'B_{k}_ci'] = boot(g); r[f'B_n_{cls}'] = len(g)
                r[f'{cls}_pps_ab_med'] = round(float(g.mean_pps_ab.median()), 2)
                r[f'{cls}_Bpp_ab_med'] = round(float(g.mean_Bpp_ab.median()), 1)
            if os.path.exists(dl) and os.path.getsize(dl) > 0:
                g = mitsu_label(dl, B); p = M.predict(g[F].replace([np.inf, -np.inf], np.nan).fillna(0).values).astype(int)
                g = g.assign(p=p)
                r['M_FPR'] = round(float(g[g.label == 'benign'].p.mean()), 3); r['M_recall'] = round(float(g[g.label == 'dga'].p.mean()), 3)
                r['M_n'] = len(g)
            rows.append(r); print(json.dumps(r), flush=True)
    pd.DataFrame(rows).to_csv(f'{OS_}/windows_dedup_check.csv', index=False)
