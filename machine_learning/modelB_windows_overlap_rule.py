"""
Consistency check for the revision: re-label the three original Windows Probe-5 sessions with the
overlap rule used for the macOS replication (a flow takes the label of the single block its
[first, last] packet interval overlaps; no-overlap = background, mixed = contaminated) and compare
Model-B flagged rates with the published first-packet rule (Table probe5: Cloudflare 100%/100%,
Google 100%/100%, Quad9 68.7%/71.2%).
"""
import json, sys
import numpy as np, pandas as pd
sys.path.insert(0, '/Users/tutruong/Desktop/Paper03-DNS-over-HTTPS/Code/machine_learning')
from process_macos_sessions import label
from modelB_on_macos_sessions import build, fit, boot, DATA

OS_ = '/Users/tutruong/Desktop/Paper03-DNS-over-HTTPS/Code/data/csv_from_pcap/os_doh_client'
W = [('win_cloudflare_1', '1.1.1.1', 'doh_capture_20260920_014023', 'blocks_20260920_024034'),
     ('win_google_1', '8.8.8.8', 'doh_capture_20260920_195435_google', 'blocks_20260920_205445'),
     ('win_quad9_1', '9.9.9.9', 'doh_capture_20260921_211840', 'blocks_20260921_221858')]

d = pd.read_csv(f'{DATA}/s2_mdoh.csv')
P, f1 = fit(pd.concat([d[d.p_type == 'browser'], d[d.mdoh == 1]], ignore_index=True))
print(f'Model-B F1 {f1:.4f}')
rows = []
for sid, ip, cap, bj in W:
    B = json.load(open(f'{OS_}/pcap/{bj}.json'))['blocks']
    f = label(sid, f'{OS_}/tranalyzer/{cap}_L7.csv', B, ip)
    counts = f.label.value_counts().to_dict()
    f = build(f); f = f[f.label.isin(['benign', 'dga'])].copy(); f['p'] = P(f).astype(int)
    r = {'session': sid, **{f'n_{k}': v for k, v in counts.items()}}
    for cls, k in (('benign', 'FPR'), ('dga', 'recall')):
        g = f[f.label == cls]; r[k] = round(float(g.p.mean()), 3); r[f'n_{cls}_used'] = len(g)
        r[f'{k}_ci_block'] = boot(g) if g.block.nunique() >= 3 else None
    rows.append(r); print(json.dumps(r))
pd.DataFrame(rows).to_csv(f'{OS_}/macos/processed/windows_overlap_rule.csv', index=False)
