"""R1.2/R2.6: Probe 3 per-tool false positive rate with capture-session bootstrap CIs and session ranges
(32 capture sessions, 8 per tool). Model-B trained exactly as in the article (modelB_on_macos_sessions.fit)."""
import json, numpy as np, pandas as pd
from modelB_on_macos_sessions import fit, DATA, F6
d = pd.read_csv(f'{DATA}/s2_mdoh.csv')
P, f1 = fit(pd.concat([d[d.p_type == 'browser'], d[d.mdoh == 1]], ignore_index=True))
t = d[d.p_type.isin(['tool_1', 'tool_2'])].copy(); t['p'] = P(t).astype(int)
def boot(g, n=2000, seed=0):
    rng = np.random.default_rng(seed); s = g.file_name.unique(); by = {k: g.p.values[g.file_name.values == k] for k in s}
    v = [np.concatenate([by[k] for k in rng.choice(s, len(s))]).mean() for _ in range(n)]
    return [round(float(np.percentile(v, 2.5)), 4), round(float(np.percentile(v, 97.5)), 4)]
R = {'model_B_F1': round(f1, 4)}
for name, g in list(t.groupby('p_name')) + [('All', t)]:
    ps = g.groupby('file_name').p.mean()
    R[name] = {'n': len(g), 'sessions': int(g.file_name.nunique()), 'Bpp_ab': round(float(g.mean_Bpp_ab.mean()), 2),
               'FPR': round(float(g.p.mean()), 4), 'ci95_session': boot(g),
               'session_min': round(float(ps.min()), 4), 'session_max': round(float(ps.max()), 4),
               'sessions_below_0.90': int((ps < 0.90).sum()), 'per_session': ps.round(4).to_dict()}
    print(name, R[name])
json.dump(R, open('results/probe3_session_ci.json', 'w'), indent=1)
