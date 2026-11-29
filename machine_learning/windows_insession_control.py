"""
Windows replication sessions (new, n=18; de-duplicated pcaps, Chromium flows removed). Positive control as macOS: can ANY model separate benign from DGA flows of the
OS client when trained on that client's own flows? Leave-one-session-out, same 6 L7 features + LightGBM
(and logistic regression), ROC-AUC on the held-out session. AUC ~0.5 => the flow features carry no
benign/DGA signal at the OS-client level (the detectors cannot be faulted for missing it);
AUC >> 0.5 => the signal exists and the detectors fail to use it.
Also: label-permutation null for the pooled LOSO AUC.
"""
import glob, numpy as np, pandas as pd, lightgbm as lgb
from sklearn.linear_model import LogisticRegression
from sklearn.preprocessing import StandardScaler
from sklearn.pipeline import make_pipeline
from sklearn.metrics import roc_auc_score
from modelB_on_macos_sessions import build, F6
from process_windows_sessions import PROC

S = [s for s in pd.read_csv(f'{PROC}/summary.csv').session if not s.endswith('_1')]
D = pd.concat([build(pd.read_csv(f'{PROC}/{s}_flows.csv')) for s in S], ignore_index=True)
D = D[D.label.isin(['benign', 'dga'])].reset_index(drop=True); y = (D.label == 'dga').astype(int).values
EXTRA = ['duration', 'pkts_ab', 'pkts_ba', 'L7_ab', 'L7_ba']
def loso(cols, mk, yy):
    sc = np.zeros(len(D))
    for s in D.session.unique():
        te = (D.session == s).values
        m = mk().fit(D.loc[~te, cols].fillna(0).values, yy[~te]); sc[te] = m.predict_proba(D.loc[te, cols].fillna(0).values)[:, 1]
    return roc_auc_score(yy, sc), sc
GB = lambda: lgb.LGBMClassifier(n_estimators=200, num_leaves=15, learning_rate=0.05, verbosity=-1, random_state=0)
LR = lambda: make_pipeline(StandardScaler(), LogisticRegression(max_iter=2000))
for name, cols in (('F6', F6), ('F6+counts', F6 + EXTRA)):
    for mn, mk in (('LightGBM', GB), ('LogReg', LR)):
        auc, _ = loso(cols, mk, y)
        print(f'{name:10s} {mn:8s} LOSO AUC = {auc:.3f}  (n={len(D)}, sessions={D.session.nunique()})')
rng = np.random.default_rng(0); null = []
for _ in range(30):
    yp = y.copy()
    for s in D.session.unique():   # permute labels within session
        i = np.where(D.session == s)[0]; yp[i] = rng.permutation(yp[i])
    null.append(loso(F6 + EXTRA, GB, yp)[0])
print(f'permutation null (F6+counts, LightGBM, 30 perms): mean {np.mean(null):.3f}, 95th pct {np.percentile(null, 95):.3f}')
