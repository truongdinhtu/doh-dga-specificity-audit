"""
Revision round: regenerate fig_confound and fig_feature_dist with the REPLICATED Probe 5 (18 Windows sessions,
de-duplicated, Chromium flows removed; 19 macOS sessions) in place of the three original Windows sessions.
Panel (c) shows benign FPR and DGA recall per client with session-clustered 95% intervals
(campaign_summary.csv). Reads only saved results and processed flow files; the only model fitted is Model-B,
re-fitted exactly as in the article to obtain nothing but the bar for its own test set (from ieee_results.json).
"""
import json, ast, numpy as np, pandas as pd, matplotlib, os
matplotlib.use('Agg'); import matplotlib.pyplot as plt
from modelB_on_macos_sessions import build
ROOT = "/Users/tutruong/Desktop/Paper03-DNS-over-HTTPS"; DATA = f"{ROOT}/Code/data/csv/generated"
RES = f"{ROOT}/Code/machine_learning/results"; FIG = f"{ROOT}/Code/machine_learning/paper_figures_ieee"
OSD = f"{ROOT}/Code/data/csv_from_pcap/os_doh_client"
F6 = ["mean_Bpp_ab", "mean_Bpp_ba", "mean_pps_ab", "mean_pps_ba", "mean_pkts_asm", "mean_bytes_asm"]
LBL = {"mean_Bpp_ab": r"$\overline{B^{pp}_{ab}}$", "mean_Bpp_ba": r"$\overline{B^{pp}_{ba}}$", "mean_pps_ab": r"$\overline{pps}_{ab}$",
       "mean_pps_ba": r"$\overline{pps}_{ba}$", "mean_pkts_asm": r"$\overline{A}_{pkt}$", "mean_bytes_asm": r"$\overline{A}_{byte}$"}
C = {'browser': '#2E7D32', 'tools': '#1565C0', 'sim': '#C62828', 'real': '#6A1B9A', 'win': '#EF6C00', 'mac': '#00838F'}

d = pd.read_csv(f"{DATA}/s2_mdoh.csv"); br = d[d.p_type == 'browser']; tools = d[d.p_type.isin(['tool_1', 'tool_2'])]; mal = d[d.mdoh == 1]
sb = pd.read_csv(f"{ROOT}/Code/data/csv_from_pcap/malicious/HKD_tranalyzer/sandbox_tranalyzer_L7_18features.csv")
def flows(proc, keep):
    S = [s for s in pd.read_csv(f"{proc}/summary.csv").session if keep(s)]
    f = pd.concat([build(pd.read_csv(f"{proc}/{s}_flows.csv")) for s in S], ignore_index=True)
    return f[f.label.isin(['benign', 'dga'])]
W = flows(f"{OSD}/windows/processed", lambda s: not s.endswith('_1')); M = flows(f"{OSD}/macos/processed", lambda s: True)
R = json.load(open(f"{RES}/ieee_results.json")); PB = json.load(open(f"{RES}/ieee_results_phaseB.json"))
P3 = json.load(open(f"{RES}/probe3_session_ci.json"))['All']
def cs(path, group=None):
    c = pd.read_csv(path); c = c[(c.detector == 'Model-B') & (c.resolver == 'all')]
    if group: c = c[c.group == group]
    r = c.iloc[0]; return (r.FPR_pooled, ast.literal_eval(r.FPR_ci)), (r.recall_pooled, ast.literal_eval(r.recall_ci))
Wf, Wr = cs(f"{OSD}/windows/processed/campaign_summary.csv", 'new'); Mf, Mr = cs(f"{OSD}/macos/processed/campaign_summary.csv")

plt.rcParams.update({'font.size': 9, 'axes.titlesize': 9.5, 'axes.labelsize': 9, 'legend.fontsize': 8, 'figure.dpi': 200})
fig, ax = plt.subplots(1, 3, figsize=(7.16, 2.7))
groups = [('Browser benign', br.mean_Bpp_ab, C['browser']), ('Tools benign', tools.mean_Bpp_ab, C['tools']),
          ('Sim. DGA', mal.mean_Bpp_ab, C['sim']), ('Sandbox malware', sb.mean_Bpp_ab, C['real']),
          ('OS Windows benign', W[W.label == 'benign'].mean_Bpp_ab, C['win']), ('OS macOS benign', M[M.label == 'benign'].mean_Bpp_ab, C['mac'])]
bp = ax[0].boxplot([g[1].clip(0, 400) for g in groups], labels=[g[0] for g in groups], patch_artist=True, showfliers=False,
                   medianprops=dict(color='k', linewidth=1.2), widths=.6)
for patch, g in zip(bp['boxes'], groups): patch.set_facecolor(g[2]); patch.set_alpha(.65)
ax[0].axhspan(60, 100, color='grey', alpha=.12); ax[0].set_ylabel(r'$\overline{B^{pp}_{ab}}$  (B/pkt)')
ax[0].set_title('(a) Dominant feature', fontweight='bold', fontsize=8)
ax[0].set_xticklabels(ax[0].get_xticklabels(), rotation=35, ha='right', fontsize=5.5)
sh = pd.Series(R['shap_s2']['share'])[F6]
ax[1].barh([LBL[f] for f in F6][::-1], sh.values[::-1] * 100, color=['#B0BEC5'] * 5 + [C['sim']], edgecolor='k', linewidth=.4)
ax[1].set_xlabel('share of mean $|\\phi_i|$  (%)', fontsize=8); ax[1].set_title('(b) SHAP concentration', fontweight='bold', fontsize=8)
for i, v in enumerate(sh.values[::-1]): ax[1].text(v * 100 + 1, i, f'{v*100:.1f}', va='center', fontsize=7)
ax[1].set_xlim(0, 85)
bars = [('Sim. DGA (test)', R['stage2_baseline']['Recall'], None, C['sim'], None),
        ('Benign tools (FPR)', P3['FPR'], P3['ci95_session'], C['tools'], None),
        ('Sandbox mal. (recall)', PB['E26_modelB_L7']['micro'], None, C['real'], None),
        ('Windows benign (FPR)', Wf[0], Wf[1], C['win'], None), ('Windows DGA (recall)', Wr[0], Wr[1], C['win'], '//'),
        ('macOS benign (FPR)', Mf[0], Mf[1], C['mac'], None), ('macOS DGA (recall)', Mr[0], Mr[1], C['mac'], '//')]
x = np.arange(len(bars))
for i, (n, v, ci, c, h) in enumerate(bars):
    ax[2].bar(i, v * 100, color=c, edgecolor='k', linewidth=.4, width=.6, hatch=h, alpha=.9)
    if ci: ax[2].errorbar(i, v * 100, yerr=[[100 * (v - ci[0])], [100 * (ci[1] - v)]], color='k', capsize=2, lw=.8)
    ax[2].text(i, (ci[1] if ci else v) * 100 + 2, f'{v*100:.1f}', ha='center', fontsize=5.6, fontweight='bold')
ax[2].set_xticks(x); ax[2].set_xticklabels([b[0] for b in bars], rotation=45, ha='right', fontsize=5.3)
ax[2].set_ylabel('classified as malicious (%)'); ax[2].set_ylim(0, 115); ax[2].set_title('(c) Model-B by source', fontweight='bold', fontsize=8)
plt.tight_layout(); plt.savefig(f"{FIG}/fig_confound.pdf", bbox_inches='tight'); plt.savefig(f"{FIG}/fig_confound.png", bbox_inches='tight'); plt.close()

fig, axes = plt.subplots(2, 3, figsize=(7.16, 3.6))
for a, f in zip(axes.ravel(), F6):
    for lab, s, c in [('browser', br[f], C['browser']), ('tools', tools[f], C['tools']), ('sim. DGA', mal[f], C['sim']),
                      ('sandbox mal.', sb[f], C['real']), (f'OS Windows benign (n={int((W.label=="benign").sum())})', W[W.label == 'benign'][f], C['win']),
                      (f'OS macOS benign (n={int((M.label=="benign").sum())})', M[M.label == 'benign'][f], C['mac'])]:
        v = s.replace([np.inf, -np.inf], np.nan).dropna(); lo, hi = np.percentile(v, [1, 99])
        a.hist(v.clip(lo, hi), bins=40, density=True, histtype='step', lw=1.1, color=c, label=lab)
    a.set_title(LBL[f], fontsize=8); a.set_yticks([]); a.tick_params(labelsize=6)
axes[0, 0].legend(fontsize=4.3, loc='upper right')
plt.tight_layout(); plt.savefig(f"{FIG}/fig_feature_dist.pdf", bbox_inches='tight'); plt.savefig(f"{FIG}/fig_feature_dist.png", bbox_inches='tight'); plt.close()
print('written', FIG, 'Windows', W.label.value_counts().to_dict(), 'macOS', M.label.value_counts().to_dict())
