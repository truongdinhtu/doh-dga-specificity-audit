"""
R2.7: what TCP-payload features mean for deployment through standard exporters. IPFIX octetDeltaCount counts
IP-layer octets (headers included); recovering payload bytes requires subtracting a per-packet header
estimate. Here: Model-B (as in the article) scored after adding a per-packet header error e to both
directions' byte counts, i.e. the error left by a wrong header estimate:
  e = 0   correct estimate (payload accounting, the training representation)
  e = +12 options present but 40 B assumed (TCP timestamps);  e = -12 the reverse
  e = +20 IPv6 traffic with an IPv4 header estimate;            e = +52 no correction (raw network-layer octets)
Recall on the 3,369 sandbox payload flows (micro) and FPR on the held-out browser benign flows of the S2 test
split (same split as the headline result).
"""
import json, numpy as np, pandas as pd
from sklearn.model_selection import train_test_split
from modelB_on_macos_sessions import fit, DATA, F6
ROOT = '/Users/tutruong/Desktop/Paper03-DNS-over-HTTPS'
d = pd.read_csv(f'{DATA}/s2_mdoh.csv'); s2 = pd.concat([d[d.p_type == 'browser'], d[d.mdoh == 1]], ignore_index=True)
P, f1 = fit(s2)
_, te = train_test_split(s2, test_size=.2, stratify=s2.mdoh, random_state=42)
ben = te[te.mdoh == 0]
sb = pd.read_csv(f'{ROOT}/Code/data/csv_from_pcap/malicious/HKD_tranalyzer/sandbox_tranalyzer_L7_18features.csv')
def shift(o, e):
    Bab = o.bytes_ab + e * o.pkts_ab; Bba = o.bytes_ba + e * o.pkts_ba
    return o.assign(mean_Bpp_ab=Bab / o.pkts_ab, mean_Bpp_ba=Bba / o.pkts_ba, mean_bytes_asm=Bba / (Bab + Bba))
R = {'model_B_F1': round(f1, 4)}
for e in (-12, 0, 12, 20, 52):
    r = {'sandbox_recall': round(float(P(shift(sb, e)).mean()), 4), 'browser_FPR': round(float(P(shift(ben, e)).mean()), 4),
         'sandbox_Bpp_ab_mean': round(float(shift(sb, e).mean_Bpp_ab.mean()), 2)}
    R[f'e={e:+d}'] = r; print(e, r)
json.dump(R, open('results/byte_layer_deployment.json', 'w'), indent=1)
