"""
Probe-5 replication (revision round): Model-B, trained exactly as in ieee_access_os_doh_client.py
(browser benign vs simulated DGA, 6 L7 features, LightGBM, seed 42), applied to label-pure flows of the
macOS OS-level DoH client sessions processed by process_macos_sessions.py. Per-session flagged rate on
benign blocks (FPR) and DGA blocks (recall), with block-bootstrap 95% intervals (blocks = experimental
unit, 8 per label per session), plus a session-level summary across sessions of each resolver.
"""
import glob, json, os
import numpy as np, pandas as pd
import lightgbm as lgb
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import RobustScaler
from sklearn.metrics import f1_score

ROOT = '/Users/tutruong/Desktop/Paper03-DNS-over-HTTPS'
DATA = f'{ROOT}/Code/data/csv/generated'
PROC = f'{ROOT}/Code/data/csv_from_pcap/os_doh_client/macos/processed'
F6 = ["mean_Bpp_ab", "mean_Bpp_ba", "mean_pps_ab", "mean_pps_ba", "mean_pkts_asm", "mean_bytes_asm"]


def build(o):   # identical feature definitions to ieee_access_os_doh_client.build()
    dur = (o.t1 - o.t0).replace(0, np.nan); pk = o.pkts_ab + o.pkts_ba; By = o.L7_ab + o.L7_ba
    f = o.assign(duration=o.t1 - o.t0, mean_Bpp_ab=o.L7_ab / o.pkts_ab, mean_Bpp_ba=o.L7_ba / o.pkts_ba,
                 mean_pps_ab=o.pkts_ab / dur, mean_pps_ba=o.pkts_ba / dur, mean_pkts_asm=o.pkts_ba / pk,
                 mean_bytes_asm=o.L7_ba / By)
    return f.replace([np.inf, -np.inf], np.nan).dropna(subset=F6).reset_index(drop=True)


def fit(df, seed=42):   # identical to ieee_access_os_doh_client.fit()
    X, y = df[F6].fillna(0), df.mdoh.astype(int)
    Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=.2, stratify=y, random_state=42)
    sc = RobustScaler(quantile_range=(5, 95))
    m = lgb.LGBMClassifier(objective='binary', num_leaves=63, n_estimators=300, learning_rate=0.05,
                           random_state=seed, verbosity=-1).fit(pd.DataFrame(sc.fit_transform(Xtr), columns=F6), ytr)
    f1 = f1_score(yte, m.predict(pd.DataFrame(sc.transform(Xte), columns=F6)))
    return (lambda Z: m.predict(pd.DataFrame(sc.transform(Z[F6].fillna(0)), columns=F6))), f1


def boot(g, n=2000, seed=0):
    rng = np.random.default_rng(seed); u = g.block.unique(); idx = {k: np.where(g.block.values == k)[0] for k in u}
    v = [g.p.values[np.concatenate([idx[k] for k in rng.choice(u, len(u))])].mean() for _ in range(n)]
    return [round(float(np.percentile(v, 2.5)), 3), round(float(np.percentile(v, 97.5)), 3)]


if __name__ == '__main__':
    d = pd.read_csv(f'{DATA}/s2_mdoh.csv')
    P, f1 = fit(pd.concat([d[d.p_type == 'browser'], d[d.mdoh == 1]], ignore_index=True))
    print(f'Model-B F1 on own test split: {f1:.4f}')
    rows = []
    for fp in sorted(glob.glob(f'{PROC}/macos_*_flows.csv')):
        f = build(pd.read_csv(fp)); f = f[f.label.isin(['benign', 'dga'])].copy(); f['p'] = P(f).astype(int)
        sid = f.session.iloc[0]; r = {'session': sid, 'resolver': sid.split('_')[1]}
        for cls, k in (('benign', 'FPR'), ('dga', 'recall')):
            g = f[f.label == cls]
            r[k] = round(float(g.p.mean()), 3); r[f'{k}_ci_block'] = boot(g); r[f'n_{cls}'] = len(g)
            r[f'{cls}_Bpp_ab_median'] = round(float(g.mean_Bpp_ab.median()), 1)
        rows.append(r); print(json.dumps(r))
    S = pd.DataFrame(rows); S.to_csv(f'{PROC}/modelB_per_session.csv', index=False)
    print(S.groupby('resolver').agg(sessions=('session', 'size'), FPR_mean=('FPR', 'mean'), FPR_min=('FPR', 'min'),
                                    FPR_max=('FPR', 'max'), recall_mean=('recall', 'mean')).round(3).to_string())
