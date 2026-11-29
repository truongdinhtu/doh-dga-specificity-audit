"""
Probe-5 replication, Windows campaign summary (revision round; R1.1/R2.1, R1.2/R2.6, R1.4).
Inputs: windows/processed/ from process_windows_sessions.py (de-duplicated pcaps, Chromium/WebView2 flows
removed by ClientHello attribution). Two groups are reported separately:
  * 'original': the three published September sessions, re-extracted from de-duplicated pcaps;
  * 'new':      the November replication sessions (per-session seed, 200 s gaps, campaign leak check).
Detectors: Model-B (this article's lineage, overlap labelling) and the reproduced Mitsuhashi stage 2
(DoHlyzer flows, first-packet labelling, label-contaminated flows excluded), as on macOS.
Uncertainty: two-stage cluster bootstrap (sessions, then blocks) from macos_campaign_summary.
Writes windows/processed/{modelB,mitsuhashi}_per_session.csv and campaign_summary.csv.
"""
import os, sys
import numpy as np, pandas as pd
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), 'r14_mitsuhashi'))
from modelB_on_macos_sessions import build, fit, DATA
from macos_campaign_summary import summarise
from process_windows_sessions import PROC, ORIG
import stage2_on_os_client as S2

BLOCKS = {o[0]: o[5] for o in ORIG}


def group(sid): return 'original' if sid.endswith('_1') else 'new'


def modelB(S):
    d = pd.read_csv(f'{DATA}/s2_mdoh.csv')
    P, _ = fit(pd.concat([d[d.p_type == 'browser'], d[d.mdoh == 1]], ignore_index=True))
    F = []
    for sid in S.session:
        f = build(pd.read_csv(f'{PROC}/{sid}_flows.csv')); f = f[f.label.isin(['benign', 'dga'])].copy()
        f['p'] = P(f).astype(int); F.append(f[['session', 'block', 'label', 'p', 'mean_pps_ab', 'mean_Bpp_ab']])
    return pd.concat(F, ignore_index=True)


def mitsu(S):
    import json
    model, Fc = S2.train(); F = []
    for sid in S.session:
        fp = f'{PROC}/{sid}_dohlyzer.csv'
        if not os.path.exists(fp): continue
        bj = BLOCKS.get(sid) or f"{os.path.dirname(PROC)}/pcap/{json.load(open(f'{os.path.dirname(PROC)}/pcap/session_{sid}.json'))['blocks_json']}"
        f, _ = S2.label(sid, fp, bj)
        f = f[(f.tls_client != 'chromium') & ~f.label_contaminated].copy()
        f['p'] = model.predict(f[Fc].replace([np.inf, -np.inf], np.nan).fillna(0).values).astype(int)
        F.append(f[['session', 'block', 'label', 'p']])
    return pd.concat(F, ignore_index=True)


def per_session(f, det):
    g = f.groupby(['session', 'label']).p.agg(['mean', 'size']).unstack()
    out = pd.DataFrame({'detector': det, 'FPR': g['mean']['benign'].round(3), 'n_benign': g['size']['benign'],
                        'recall': g['mean']['dga'].round(3), 'n_dga': g['size']['dga']}).reset_index()
    return out


if __name__ == '__main__':
    S = pd.read_csv(f'{PROC}/summary.csv')
    B, M = modelB(S), mitsu(S)
    pd.set_option('display.width', 250)
    ps = pd.concat([per_session(B, 'Model-B'), per_session(M, 'Mitsuhashi-stage2')])
    ps.to_csv(f'{PROC}/per_session.csv', index=False); print(ps.to_string(index=False))
    rows = []
    for grp in ('original', 'new'):
        for f, det in ((B, 'Model-B'), (M, 'Mitsuhashi-stage2')):
            g = f[f.session.map(group) == grp]
            if g.session.nunique() == 0: continue
            for r in summarise(g, det): rows.append({'group': grp, **r})
    C = pd.DataFrame(rows); C.to_csv(f'{PROC}/campaign_summary.csv', index=False)
    print(C[['group', 'detector', 'resolver', 'sessions', 'n_benign', 'n_dga', 'FPR_pooled', 'FPR_ci', 'recall_pooled',
             'recall_ci', 'benign_minus_dga', 'benign_minus_dga_ci']].to_string(index=False))
    print('\nModel-B feature medians (pps_ab, Bpp_ab) by group/label:')
    print(B.assign(group=B.session.map(group)).groupby(['group', 'label'])[['mean_pps_ab', 'mean_Bpp_ab']].median().round(2))
