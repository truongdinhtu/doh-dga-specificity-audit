"""
R1.4: apply the reproduced Mitsuhashi et al. (CCNC 2023) stage-2 detector, trained exactly on
its published data (CIRA-CIC-DoHBrw-2020 Normal DoH vs DoH-DGA-Malware-Traffic-HKD Suspicious
DoH; 28 DoHlyzer features; CatBoost depth=14, l2_leaf_reg=1), to DoHlyzer flows extracted from
our operating-system-client sessions (Windows 11 Probe-5 sessions; macOS replication sessions).

Features for our sessions come from DoHlyzer @86bd1dc (one-line bug fix, dohlyzer_patch.diff),
run offline in an isolated container; validated against the authors' published Sisron CSV
(744/744 flows; 23/29 features bit-identical, 4 within rounding, 2 mode-based features differ
on float ties).

Labelling: a flow takes the label of the generator block containing its first packet
(DoHlyzer TimeStamp, UTC, 1-s resolution); flows whose last packet falls after the next
block's start under a different label are flagged label_contaminated and excluded from the
primary (label-pure) estimate, as in Probe 5. Uncertainty: block bootstrap (blocks are the
experimental unit) and, where >= 3 sessions exist, session-level summaries.
"""
import glob, json, os, sys
import numpy as np, pandas as pd
from catboost import CatBoostClassifier

ROOT = '/Users/tutruong/Desktop/Paper03-DNS-over-HTTPS'
EXT = f'{ROOT}/Code/data/external_mitsuhashi'
OS_ = f'{ROOT}/Code/data/csv_from_pcap/os_doh_client'
OUT = f'{ROOT}/Code/machine_learning/r14_mitsuhashi/results'
META = ['SourceIP', 'DestinationIP', 'SourcePort', 'DestinationPort', 'TimeStamp', 'Label', 'DoH', 'Duration']

# (session id, OS, resolver, DoHlyzer csv, blocks json)
SESSIONS = [
    ('win_cloudflare_1', 'windows', 'cloudflare', f'{EXT}/dohlyzer_out/windows/doh_capture_20260920_014023.csv', f'{OS_}/pcap/blocks_20260920_024034.json'),
    ('win_google_1', 'windows', 'google', f'{EXT}/dohlyzer_out/windows/doh_capture_20260920_195435_google.csv', f'{OS_}/pcap/blocks_20260920_205445.json'),
    ('win_quad9_1', 'windows', 'quad9', f'{EXT}/dohlyzer_out/windows/doh_capture_20260921_211840.csv', f'{OS_}/pcap/blocks_20260921_221858.json'),
]
for meta in sorted(glob.glob(f'{OS_}/macos/pcap/session_macos_*.json')):   # non-pilot macOS sessions
    m = json.load(open(meta)); base = m['session_id']
    csv = f'{EXT}/dohlyzer_out/macos/{base}.csv'
    if os.path.exists(csv) and m.get('blocks_json'):
        SESSIONS.append((base, 'macos', m['resolver'], csv, f'{OS_}/macos/pcap/{m["blocks_json"]}'))


def train():
    d = pd.read_csv(f'{EXT}/combined/l2-total-malware.csv')
    F = [c for c in d.columns if c not in META]
    assert len(F) == 28, F
    y = (d.Label == 'Malicious').astype(int).values
    m = CatBoostClassifier(depth=14, l2_leaf_reg=1, random_seed=0, verbose=0, thread_count=-1)
    m.fit(d[F].replace([np.inf, -np.inf], np.nan).fillna(0).values, y)
    return m, F


def label(sid, csv, blocks_json):
    f = pd.read_csv(csv)
    f = f[f.DoH.astype(str).str.lower() == 'true'].copy()                     # flows to/from a DoH resolver
    f['t0'] = pd.to_datetime(f.TimeStamp).dt.tz_localize('UTC').astype('int64') / 1e9
    f['t1'] = f.t0 + f.Duration
    B = json.load(open(blocks_json))['blocks']
    def find(t):
        for i, b in enumerate(B):
            if b['t_start'] - 1 <= t <= b['t_end']: return i
        return -1
    f['bi'] = f.t0.apply(find); n_gap = int((f.bi < 0).sum()); f = f[f.bi >= 0].copy()
    lab = lambda l: 'benign' if l == 'benign' else 'dga'
    f['label'] = f.bi.apply(lambda i: lab(B[i]['label']))
    nxt_start = f.bi.apply(lambda i: B[i + 1]['t_start'] if i + 1 < len(B) else np.inf)
    nxt_lab = f.bi.apply(lambda i: lab(B[i + 1]['label']) if i + 1 < len(B) else None)
    f['label_contaminated'] = (f.t1 > nxt_start) & nxt_lab.notna() & (nxt_lab != f.label)
    f['block'] = sid + '_' + f.bi.astype(str); f['session'] = sid
    return f.reset_index(drop=True), n_gap


def block_boot(g, n=2000, seed=0):
    rng = np.random.default_rng(seed); u = g.block.unique(); idx = {k: np.where(g.block.values == k)[0] for k in u}
    v = [g.p.values[np.concatenate([idx[k] for k in rng.choice(u, len(u))])].mean() for _ in range(n)]
    return [round(float(np.percentile(v, 2.5)), 4), round(float(np.percentile(v, 97.5)), 4)]


if __name__ == '__main__':
    os.makedirs(OUT, exist_ok=True)
    model, F = train()
    R = {'model': 'CatBoost depth=14 l2_leaf_reg=1, trained on full published l2-total-malware.csv', 'sessions': {}}
    allf = []
    for sid, osn, res, csv, bj in SESSIONS:
        f, n_gap = label(sid, csv, bj)
        f['p'] = model.predict(f[F].replace([np.inf, -np.inf], np.nan).fillna(0).values).astype(int)
        f['os'] = osn; f['resolver'] = res; allf.append(f)
        pure = f[~f.label_contaminated]
        row = {'os': osn, 'resolver': res, 'n_flows': int(len(f)), 'n_label_pure': int(len(pure)), 'n_in_gaps': n_gap}
        for cls, key in (('benign', 'flagged_benign_FPR'), ('dga', 'flagged_dga_recall')):
            g = pure[pure.label == cls]
            row[key] = round(float(g.p.mean()), 4) if len(g) else None
            row[key + '_n'] = int(len(g)); row[key + '_blocks'] = int(g.block.nunique())
            row[key + '_ci95_block'] = block_boot(g) if g.block.nunique() >= 3 else None
        R['sessions'][sid] = row
        print(sid, {k: row[k] for k in row if not k.endswith('_ci95_block')}, flush=True)
    A = pd.concat(allf); A.to_csv(f'{OUT}/stage2_on_os_client_flows.csv', index=False)
    P = A[~A.label_contaminated]
    for osn in sorted(P.os.unique()):
        g = P[(P.os == osn) & (P.label == 'benign')]
        s = g.groupby('session').p.mean()
        R[f'{osn}_benign_session_level'] = {'n_sessions': int(len(s)), 'per_session_FPR': s.round(4).to_dict(),
                                            'mean_of_sessions': round(float(s.mean()), 4) if len(s) else None,
                                            'min': round(float(s.min()), 4) if len(s) else None,
                                            'max': round(float(s.max()), 4) if len(s) else None}
    json.dump(R, open(f'{OUT}/stage2_on_os_client.json', 'w'), indent=1)
    print(json.dumps({k: v for k, v in R.items() if k.endswith('session_level')}, indent=1))
