"""
Probe-5 replication, macOS campaign summary (revision round; R1.1/R2.1, R1.2/R2.6, R1.4).

For each detector (Model-B: this article's lineage; Mitsuhashi stage 2: independent published detector)
and each resolver, report the flagged rate on benign blocks (FPR) and on DGA blocks (recall):
  * session-level: mean, min, max over independent sessions;
  * pooled flow rate with a two-stage cluster bootstrap 95% CI (resample sessions, then blocks
    within each resampled session), so the interval reflects session-to-session variation;
  * benign-minus-DGA flagged-rate difference with the same bootstrap (does the detector separate the
    two classes on this client?).
Sensitivity: Cloudflare session 152337 had 158 QUIC packets inside block 0; re-estimate without it.
Writes macos/processed/campaign_summary.csv and prints a table.
"""
import json
import numpy as np, pandas as pd
from modelB_on_macos_sessions import build, fit, DATA, PROC

ROOT = '/Users/tutruong/Desktop/Paper03-DNS-over-HTTPS'
R14 = f'{ROOT}/Code/machine_learning/r14_mitsuhashi/results/stage2_on_os_client_flows.csv'


def modelB_flows():
    d = pd.read_csv(f'{DATA}/s2_mdoh.csv')
    P, _ = fit(pd.concat([d[d.p_type == 'browser'], d[d.mdoh == 1]], ignore_index=True))
    S = pd.read_csv(f'{PROC}/summary.csv')
    F = []
    for sid in S.session:
        f = build(pd.read_csv(f'{PROC}/{sid}_flows.csv')); f = f[f.label.isin(['benign', 'dga'])].copy()
        f['p'] = P(f).astype(int); F.append(f[['session', 'block', 'label', 'p']])
    return pd.concat(F, ignore_index=True)


def mitsu_flows():
    f = pd.read_csv(R14); f = f[f.session.str.startswith('macos_') & ~f.label_contaminated]
    f = f[f.label.isin(['benign', 'dga'])]
    return f[['session', 'block', 'label', 'p']].reset_index(drop=True)


def two_stage(f, n=4000, seed=0):
    """Cluster bootstrap: sessions, then blocks within session. Returns CIs for benign, dga, benign-dga."""
    rng = np.random.default_rng(seed); sess = f.session.unique()
    by = {s: {c: {b: g.p.values for b, g in f[(f.session == s) & (f.label == c)].groupby('block')}
              for c in ('benign', 'dga')} for s in sess}
    out = {'benign': [], 'dga': [], 'diff': []}
    for _ in range(n):
        r = {}
        for c in ('benign', 'dga'):
            v = []
            for s in rng.choice(sess, len(sess)):
                bl = list(by[s][c].values())
                v += [bl[i] for i in rng.choice(len(bl), len(bl))]
            r[c] = np.concatenate(v).mean()
        out['benign'].append(r['benign']); out['dga'].append(r['dga']); out['diff'].append(r['benign'] - r['dga'])
    return {k: [round(float(np.percentile(v, 2.5)), 3), round(float(np.percentile(v, 97.5)), 3)] for k, v in out.items()}


def summarise(f, det):
    rows = []
    f = f.assign(resolver=f.session.str.split('_').str[1])
    for res, g in list(f.groupby('resolver')) + [('all', f)]:
        ps = g.groupby(['session', 'label']).p.mean().unstack()
        ci = two_stage(g)
        rows.append({'detector': det, 'resolver': res, 'sessions': g.session.nunique(),
                     'n_benign': int((g.label == 'benign').sum()), 'n_dga': int((g.label == 'dga').sum()),
                     'FPR_pooled': round(g[g.label == 'benign'].p.mean(), 3), 'FPR_ci': ci['benign'],
                     'FPR_session_mean': round(ps.benign.mean(), 3), 'FPR_session_min': round(ps.benign.min(), 3),
                     'FPR_session_max': round(ps.benign.max(), 3),
                     'recall_pooled': round(g[g.label == 'dga'].p.mean(), 3), 'recall_ci': ci['dga'],
                     'recall_session_mean': round(ps.dga.mean(), 3),
                     'benign_minus_dga': round(g[g.label == 'benign'].p.mean() - g[g.label == 'dga'].p.mean(), 3),
                     'benign_minus_dga_ci': ci['diff']})
    return rows


if __name__ == '__main__':
    B, M = modelB_flows(), mitsu_flows()
    rows = summarise(B, 'Model-B') + summarise(M, 'Mitsuhashi-stage2')
    S = pd.DataFrame(rows); S.to_csv(f'{PROC}/campaign_summary.csv', index=False)
    pd.set_option('display.width', 250)
    print(S[['detector', 'resolver', 'sessions', 'n_benign', 'n_dga', 'FPR_pooled', 'FPR_ci', 'FPR_session_min',
             'FPR_session_max', 'recall_pooled', 'recall_ci', 'benign_minus_dga', 'benign_minus_dga_ci']].to_string(index=False))
    s1 = 'macos_cloudflare_20261114_152337'
    sens = B[~((B.session == s1) & (B.block == f'{s1}_0'))]
    cf = sens[sens.session.str.contains('cloudflare')]
    print('\nSensitivity (Model-B, Cloudflare, drop QUIC-affected block 0 of', s1 + '):',
          json.dumps({'FPR': round(cf[cf.label == 'benign'].p.mean(), 3), 'recall': round(cf[cf.label == 'dga'].p.mean(), 3)}))
