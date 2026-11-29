"""
R1.4: reproduce the stage-2 classifier of Mitsuhashi et al. (CCNC 2023) from their published data.
Data: CIRA-CIC-DoHBrw-2020-and-DoH-DGA-Malware-Traffic-HKD.zip (l2-total-malware.csv,
19,807 Normal DoH vs 4,212 Suspicious DoH), 28 DoHlyzer features (Table I of the paper).
Model as selected in their Table IV: CatBoost, max_depth=14, l2_leaf_reg=1, other params default.
Protocol as in their Sec. IV-C: stratified 10-fold CV; report accuracy/precision/recall/F1.
Reported target (Table V, 2nd stage): acc 0.9997, P 0.9995, R 0.9992, F 0.9994.
"""
import json, os, time, numpy as np, pandas as pd
from sklearn.model_selection import StratifiedKFold
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score
from catboost import CatBoostClassifier

ROOT = '/Users/tutruong/Desktop/Paper03-DNS-over-HTTPS'
L2 = f'{ROOT}/Code/data/external_mitsuhashi/combined/l2-total-malware.csv'
OUT = f'{ROOT}/Code/machine_learning/r14_mitsuhashi/results'
META = ['SourceIP', 'DestinationIP', 'SourcePort', 'DestinationPort', 'TimeStamp', 'Label']

def load():
    d = pd.read_csv(L2)
    feats = [c for c in d.columns if c not in META]
    assert len(feats) == 29, feats   # Duration + 28 Table-I features
    d['y'] = (d.Label == 'Malicious').astype(int)
    return d, feats

def model(seed=0):
    return CatBoostClassifier(depth=14, l2_leaf_reg=1, random_seed=seed, verbose=0, thread_count=-1)

if __name__ == '__main__':
    os.makedirs(OUT, exist_ok=True)
    d, feats = load()
    # Table I lists 28 features; DoHlyzer also emits Duration. Report both variants.
    variants = {'28_tableI': [f for f in feats if f != 'Duration']}   # Table I lists 28 (no Duration)
    R = {'n': int(len(d)), 'n_benign': int((d.y == 0).sum()), 'n_malicious': int(d.y.sum()), 'variants': {}}
    for name, F in variants.items():
        X, y = d[F].replace([np.inf, -np.inf], np.nan).fillna(0).values, d.y.values
        rows = []
        for k, (tr, te) in enumerate(StratifiedKFold(10, shuffle=True, random_state=0).split(X, y)):
            t = time.time(); m = model(k).fit(X[tr], y[tr]); p = m.predict(X[te]).astype(int)
            rows.append(dict(acc=accuracy_score(y[te], p), P=precision_score(y[te], p), R=recall_score(y[te], p),
                             F=f1_score(y[te], p)))
            print(name, k, {a: round(b, 4) for a, b in rows[-1].items()}, f'{time.time()-t:.0f}s', flush=True)
        df = pd.DataFrame(rows)
        R['variants'][name] = {'features': F, 'mean': df.mean().round(4).to_dict(), 'std': df.std().round(4).to_dict()}
        print(name, 'MEAN', R['variants'][name]['mean'], flush=True)
    json.dump(R, open(f'{OUT}/stage2_reproduce.json', 'w'), indent=1)
