# -*- coding: utf-8 -*-
"""
Demo: why ML beats a naive fixed threshold for SYN Flood detection.
A simple rule "alert if packets/sec > T" cannot get both low false alarms
AND catch slow attacks. The ML model (Random Forest) does both, because it
uses syn_ack_ratio etc., not just volume.
Outputs: results/figures/08_threshold_tradeoff.png, 09_why_ml_2d.png, results/threshold_vs_ml.txt
"""
from pathlib import Path
import numpy as np, pandas as pd
import matplotlib; matplotlib.use("Agg")
import matplotlib.pyplot as plt
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import cross_val_predict, StratifiedKFold

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "results"
(OUT / "figures").mkdir(parents=True, exist_ok=True)
BLUE, RED, GREEN = "#2563EB", "#DC2626", "#059669"
df = pd.read_csv(ROOT / "data" / "dataset.csv").replace([np.inf,-np.inf],np.nan).dropna().drop_duplicates().reset_index(drop=True)
FEAT=[c for c in df.columns if c!="label"]
y = df["label"].values
rate = df["pkts_per_sec"].values
N = (y==0); A = (y==1)

# ---------- naive threshold sweep on packets/sec ----------
ths = np.linspace(0, rate.max(), 300)
false_alarm = []   # % of NORMAL windows wrongly flagged
missed      = []   # % of ATTACK windows missed
for t in ths:
    pred = rate > t
    false_alarm.append(100*np.mean(pred[N]))          # normal flagged as attack
    missed.append(100*np.mean(~pred[A]))              # attack not flagged
false_alarm=np.array(false_alarm); missed=np.array(missed)

# best naive threshold by F1
best_t, best_f1, best_stats = None, -1, None
for t in ths:
    pred = rate > t
    tp=np.sum(pred[A]); fp=np.sum(pred[N]); fn=np.sum(~pred[A])
    prec=tp/(tp+fp) if tp+fp else 0; rec=tp/(tp+fn) if tp+fn else 0
    f1=2*prec*rec/(prec+rec) if prec+rec else 0
    if f1>best_f1:
        best_f1=f1; best_t=t; best_stats=(fp, fn, rec, 100*fp/N.sum())

# ---------- ML (honest, cross-validated predictions) ----------
rf=RandomForestClassifier(n_estimators=200,random_state=42)
ml_pred=cross_val_predict(rf, df[FEAT], y, cv=StratifiedKFold(5,shuffle=True,random_state=42))
ml_fp=int(np.sum((ml_pred==1)&(y==0))); ml_fn=int(np.sum((ml_pred==0)&(y==1)))
ml_fpr=100*ml_fp/N.sum(); ml_rec=100*np.sum((ml_pred==1)&(y==1))/A.sum()

# ===== Figure 08: the naive tradeoff =====
plt.figure(figsize=(9,5.5))
plt.plot(ths, false_alarm, color=RED,  lw=2, label="False alarms on NORMAL traffic (%)")
plt.plot(ths, missed,      color=BLUE, lw=2, label="Attacks MISSED (%)")
plt.axvline(best_t, color="grey", ls="--", alpha=0.7)
plt.text(best_t+40, 55, f"best single\nthreshold\n(still flawed)", fontsize=8, color="grey")
plt.scatter([rate.max()*0.80],[ml_fpr], color=GREEN, s=90, zorder=5,
            label=f"ML model: {ml_fpr:.1f}% false alarms, {100-ml_rec:.1f}% missed")
plt.xlabel("Naive threshold on packets/sec"); plt.ylabel("percent")
plt.title("A fixed packet-rate rule can't win: lower one error raises the other")
plt.legend(); plt.tight_layout(); plt.savefig(OUT/"figures"/"08_threshold_tradeoff.png",dpi=120); plt.close()

# ===== Figure 09: why ML works (2D) =====
plt.figure(figsize=(8,6))
plt.scatter(df["pkts_per_sec"][N], df["syn_ack_ratio"][N], s=18, color=BLUE, alpha=0.6, label="normal")
plt.scatter(df["pkts_per_sec"][A], df["syn_ack_ratio"][A], s=18, color=RED,  alpha=0.6, label="attack")
plt.axvline(best_t, color="grey", ls="--", label=f"naive rule (rate>{best_t:.0f})")
plt.yscale("symlog"); plt.xlabel("packets/sec"); plt.ylabel("syn_ack_ratio (log)")
plt.title("ML uses syn_ack_ratio too: legit BURSTS (high rate, low ratio) stay safe")
plt.legend(); plt.tight_layout(); plt.savefig(OUT/"figures"/"09_why_ml_2d.png",dpi=120); plt.close()

# ---------- numbers ----------
fp,fn,rec,fpr = best_stats
burst_fp = int(np.sum((rate>best_t)&N))   # legit windows flagged by best naive rule
lines=[
 "DEMO: NAIVE THRESHOLD vs MACHINE LEARNING",
 "="*45,
 f"Dataset: {len(df)} windows ({N.sum()} normal, {A.sum()} attack)",
 "",
 f"BEST naive rule  'alert if packets/sec > {best_t:.0f}':",
 f"   - false alarms on normal traffic : {burst_fp} windows ({fpr:.1f}%)",
 f"   - attacks missed                 : {fn} windows ({100*fn/A.sum():.1f}%)",
 f"   - F1 score                       : {best_f1:.3f}",
 "",
 f"MACHINE LEARNING (Random Forest, 5-fold cross-validated):",
 f"   - false alarms on normal traffic : {ml_fp} windows ({ml_fpr:.1f}%)",
 f"   - attacks missed                 : {ml_fn} windows ({100-ml_rec:.1f}%)",
 "",
 "CONCLUSION:",
 f" - A packet-rate rule only works in a narrow, hand-tuned sweet spot (~{best_t:.0f}/s)",
 "   that depends on knowing this exact traffic in advance.",
 f" - Even at its best it still MISSES {fn} slow/low-rate attack windows ({100*fn/A.sum():.1f}%).",
 "   To catch those by volume you must lower the threshold, and false alarms explode",
 "   (see the red curve in figure 08).",
 " - The ML model reaches the good corner automatically and catches the slow attacks",
 "   using syn_ack_ratio (figure 09: the red dots LEFT of the line, high on the y-axis).",
 "   It would also catch an attacker who throttles volume to look normal - a rate rule cannot.",
 " => This is WHY ML is used instead of a fixed threshold.",
]
open(OUT/"threshold_vs_ml.txt","w",encoding="utf-8").write("\n".join(lines))
print("\n".join(lines))
print("\nSaved figures 08 & 09 and results/threshold_vs_ml.txt")
