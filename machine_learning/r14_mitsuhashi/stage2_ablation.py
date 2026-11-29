"""
R1.4 follow-up: the reproduced Mitsuhashi stage-2 detector flags 0% of OS-client flows, benign
AND DGA. Its top feature (median request/response time) is 0.4 ms for HKD malware (a resolver
on the capture LAN answering NXDOMAIN) vs 15.5 ms for CIRA browsers and 44-73 ms for our
OS-client sessions (public resolvers). Test whether the detector is keyed to resolver distance:

  full      : all 28 Table-I features (as published)
  no_rt     : drop the 8 Request/response-time features
  size_only : packet-length and byte-count features only (no timing, no rates)

For each: held-out accuracy on the published data (stratified 80/20, same CatBoost config),
positive control (our re-extracted Sisron flows, label Malicious), and flagged rate on
label-pure OS-client benign / DGA flows per session.
"""
import json, numpy as np, pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score
from catboost import CatBoostClassifier

ROOT = '/Users/tutruong/Desktop/Paper03-DNS-over-HTTPS'
E = f'{ROOT}/Code/data/external_mitsuhashi'; OUT = f'{ROOT}/Code/machine_learning/r14_mitsuhashi/results'
META = ['SourceIP', 'DestinationIP', 'SourcePort', 'DestinationPort', 'TimeStamp', 'Label', 'DoH', 'Duration']
l2 = pd.read_csv(f'{E}/combined/l2-total-malware.csv'); y = (l2.Label == 'Malicious').astype(int).values
F28 = [c for c in l2.columns if c not in META]
RT = [c for c in F28 if c.startswith('ResponseTime')]
SIZE = [c for c in F28 if c.startswith('PacketLength') or c in ('FlowBytesSent', 'FlowBytesReceived')]
V = {'full': F28, 'no_rt': [c for c in F28 if c not in RT], 'size_only': SIZE}
os_ = pd.read_csv(f'{OUT}/stage2_on_os_client_flows.csv'); os_ = os_[~os_.label_contaminated]
sis = pd.read_csv(f'{E}/validate/sisron_ours.csv')
X = lambda d, F: d[F].replace([np.inf, -np.inf], np.nan).fillna(0).values
R = {}
for name, F in V.items():
    tr, te = train_test_split(np.arange(len(l2)), test_size=.2, stratify=y, random_state=0)
    m = CatBoostClassifier(depth=14, l2_leaf_reg=1, random_seed=0, verbose=0, thread_count=-1).fit(X(l2.iloc[tr], F), y[tr])
    r = {'n_features': len(F), 'heldout_acc': round(accuracy_score(y[te], m.predict(X(l2.iloc[te], F)).astype(int)), 4),
         'positive_control_sisron_recall': round(float(m.predict(X(sis, F)).astype(int).mean()), 4)}
    p = m.predict(X(os_, F)).astype(int); g = os_.assign(p=p)
    r['os_client'] = {f'{s}|{l}': round(float(v), 4) for (s, l), v in g.groupby(['session', 'label']).p.mean().items()}
    R[name] = r; print(name, json.dumps(r), flush=True)
json.dump(R, open(f'{OUT}/stage2_ablation.json', 'w'), indent=1)
