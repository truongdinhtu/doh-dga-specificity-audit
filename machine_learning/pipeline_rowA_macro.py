"""R1.5: row A of the consolidated extraction table: Tranalyzer2 network-layer bytes on exactly the 3,369
flows retained under TCP-payload accounting (micro and per-family/macro recall). Flow construction copied
from ieee_access_phaseB.py (t2_flows/build) so the population is identical."""
import json, numpy as np, pandas as pd
from modelB_on_macos_sessions import fit, DATA, F6
ROOT = '/Users/tutruong/Desktop/Paper03-DNS-over-HTTPS'; T2 = f'{ROOT}/Code/data/csv_from_pcap/malicious/HKD_tranalyzer'
def rd(p):
    df = pd.read_csv(p, sep='\t'); df.columns = [c.lstrip('%') for c in df.columns]; return df
def t2_flows(fam):
    l3 = rd(f'{T2}/{fam}-doh-24h_L3.csv'); l7 = rd(f'{T2}/{fam}-doh-24h_L7.csv')
    m = l3.merge(l7[['flowInd', 'dir', 'l7BytesSnt']], on=['flowInd', 'dir'])
    a = m[m.dir == 'A'].set_index('flowInd'); b = m[m.dir == 'B'].set_index('flowInd'); i = a.index.intersection(b.index); a, b = a.loc[i], b.loc[i]
    o = pd.DataFrame({'duration': np.maximum(a.timeLast, b.timeLast) - np.minimum(a.timeFirst, b.timeFirst), 'pkts_ab': a.pktsSnt,
                      'pkts_ba': b.pktsSnt, 'L3_ab': a.l3BytesSnt, 'L3_ba': b.l3BytesSnt, 'L7_ab': a.l7BytesSnt, 'L7_ba': b.l7BytesSnt, 'dstPort': a.dstPort})
    o['family'] = fam; return o[o.dstPort == 443].reset_index(drop=True)
def feats(o, layer):
    Bab, Bba = o[f'{layer}_ab'], o[f'{layer}_ba']; dur = o.duration.replace(0, np.nan); pk = o.pkts_ab + o.pkts_ba
    return pd.DataFrame({'mean_Bpp_ab': Bab / o.pkts_ab, 'mean_Bpp_ba': Bba / o.pkts_ba, 'mean_pps_ab': o.pkts_ab / dur,
                         'mean_pps_ba': o.pkts_ba / dur, 'mean_pkts_asm': o.pkts_ba / pk, 'mean_bytes_asm': Bba / (Bab + Bba), 'family': o.family})
raw = pd.concat([t2_flows(f) for f in ['padcrypt', 'sisron', 'tinba', 'zloader']], ignore_index=True)
L7 = feats(raw, 'L7').replace([np.inf, -np.inf], np.nan); keep = L7[F6].notna().all(axis=1)   # payload-bearing flows
d = pd.read_csv(f'{DATA}/s2_mdoh.csv'); P, _ = fit(pd.concat([d[d.p_type == 'browser'], d[d.mdoh == 1]], ignore_index=True))
R = {}
for layer in ('L7', 'L3'):
    f = feats(raw[keep], layer); f['p'] = P(f).astype(int); pf = f.groupby('family').p.mean()
    R[layer] = {'n': int(len(f)), 'Bpp_ab': round(float(f.mean_Bpp_ab.mean()), 2), 'micro': round(float(f.p.mean()), 4),
                'macro': round(float(pf.mean()), 4), 'per_family': pf.round(4).to_dict()}
    print(layer, R[layer])
json.dump(R, open('results/pipeline_rowA.json', 'w'), indent=1)
