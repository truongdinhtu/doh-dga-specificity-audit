"""
R1.4 ablation re-run on the revision-round campaigns (stage2_ablation.py covered only the three original
Windows sessions). Same three variants (full 28 / no response-time 20 / size-only 10), same CatBoost config
and 80/20 split, Sisron positive control; flagged rates on label-pure flows, pooled per OS, for
  * macOS: 19 sessions (stage2_on_os_client_flows.csv, macos_*),
  * Windows new: 18 sessions (windows/processed/*_dohlyzer.csv, Chromium/WebView2 flows removed),
  * Windows original: 3 sessions from de-duplicated pcaps.
"""
import glob, json, os, sys
import numpy as np, pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score
from catboost import CatBoostClassifier
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
import stage2_on_os_client as S2
from process_windows_sessions import PROC, ORIG

ROOT = '/Users/tutruong/Desktop/Paper03-DNS-over-HTTPS'
E = f'{ROOT}/Code/data/external_mitsuhashi'; OUT = f'{ROOT}/Code/machine_learning/r14_mitsuhashi/results'
META = ['SourceIP', 'DestinationIP', 'SourcePort', 'DestinationPort', 'TimeStamp', 'Label', 'DoH', 'Duration']
l2 = pd.read_csv(f'{E}/combined/l2-total-malware.csv'); y = (l2.Label == 'Malicious').astype(int).values
F28 = [c for c in l2.columns if c not in META]
RT = [c for c in F28 if c.startswith('ResponseTime')]
SIZE = [c for c in F28 if c.startswith('PacketLength') or c in ('FlowBytesSent', 'FlowBytesReceived')]
V = {'full': F28, 'no_rt': [c for c in F28 if c not in RT], 'size_only': SIZE}

mac = pd.read_csv(f'{OUT}/stage2_on_os_client_flows.csv')
mac = mac[mac.session.str.startswith('macos_') & ~mac.label_contaminated].assign(group='macos')
W = []
BL = {o[0]: o[5] for o in ORIG}
for sid in pd.read_csv(f'{PROC}/summary.csv').session:
    bj = BL.get(sid) or f"{os.path.dirname(PROC)}/pcap/{json.load(open(f'{os.path.dirname(PROC)}/pcap/session_{sid}.json'))['blocks_json']}"
    f, _ = S2.label(sid, f'{PROC}/{sid}_dohlyzer.csv', bj)
    W.append(f[(f.tls_client != 'chromium') & ~f.label_contaminated].assign(group='windows_original' if sid.endswith('_1') else 'windows_new'))
D = pd.concat([mac] + W, ignore_index=True)
sis = pd.read_csv(f'{E}/validate/sisron_ours.csv')
X = lambda d, F: d[F].replace([np.inf, -np.inf], np.nan).fillna(0).values
R = {}
for name, F in V.items():
    tr, te = train_test_split(np.arange(len(l2)), test_size=.2, stratify=y, random_state=0)
    m = CatBoostClassifier(depth=14, l2_leaf_reg=1, random_seed=0, verbose=0, thread_count=-1).fit(X(l2.iloc[tr], F), y[tr])
    g = D.assign(p=m.predict(X(D, F)).astype(int))
    r = {'n_features': len(F), 'heldout_acc': round(accuracy_score(y[te], m.predict(X(l2.iloc[te], F)).astype(int)), 4),
         'sisron_recall': round(float(m.predict(X(sis, F)).astype(int).mean()), 4),
         'flagged': {f'{k}|{l}': [round(float(v.mean()), 3), int(len(v))] for (k, l), v in g.groupby(['group', 'label']).p}}
    R[name] = r; print(name, json.dumps(r), flush=True)
json.dump(R, open(f'{OUT}/stage2_ablation_campaign.json', 'w'), indent=1)
