# -*- coding: utf-8 -*-
"""
Analyse the dataset, then train and compare 7 models.

Input : data/dataset.csv  (882 windows, label 0=normal / 1=attack)
Output: results/  -> figures (PNG), results table (CSV), summary (JSON)
"""
import os, time, json, warnings
warnings.filterwarnings("ignore")
import numpy as np
import pandas as pd
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from pathlib import Path

from sklearn.model_selection import train_test_split, cross_val_score, StratifiedKFold
from sklearn.preprocessing import StandardScaler
from sklearn.pipeline import make_pipeline
from sklearn.metrics import (accuracy_score, precision_score, recall_score, f1_score,
                             confusion_matrix, roc_curve, auc)
from sklearn.neighbors import KNeighborsClassifier
from sklearn.tree import DecisionTreeClassifier
from sklearn.ensemble import RandomForestClassifier
from sklearn.svm import SVC
from sklearn.linear_model import LogisticRegression
from sklearn.naive_bayes import GaussianNB
from xgboost import XGBClassifier

ROOT = Path(__file__).resolve().parents[1]
OUT = str(ROOT / "results")
FIG = os.path.join(OUT, "figures")
os.makedirs(FIG, exist_ok=True)
plt.rcParams.update({"figure.dpi": 110, "font.size": 10})
BLUE, RED = "#2563EB", "#DC2626"

# =====================================================================
# PREPROCESSING & ANALYSIS
# =====================================================================
print("="*60); print("PREPROCESSING & ANALYSIS"); print("="*60)

df = pd.read_csv(ROOT / "data" / "dataset.csv")
print(f"Loaded: {len(df)} rows, {df.shape[1]-1} features")

# clean: inf/nan, duplicates
df = df.replace([np.inf, -np.inf], np.nan).dropna()
before = len(df)
df = df.drop_duplicates().reset_index(drop=True)
print(f"Removed {before-len(df)} duplicate rows -> {len(df)} unique rows")
print("Class balance (0=normal, 1=attack):")
print(df["label"].value_counts().to_string())

FEATURES = [c for c in df.columns if c != "label"]
X = df[FEATURES]; y = df["label"]

# ---- Figure 1: class balance ----
plt.figure(figsize=(5,4))
counts = df["label"].value_counts().sort_index()
plt.bar(["Normal (0)","Attack (1)"], counts.values, color=[BLUE,RED])
for i,v in enumerate(counts.values): plt.text(i, v+2, str(v), ha="center", fontweight="bold")
plt.title("Class balance (after cleaning)"); plt.ylabel("windows")
plt.tight_layout(); plt.savefig(f"{FIG}/01_class_balance.png"); plt.close()

# ---- Figure 2: distributions of key features (normal vs attack) ----
key = ["syn_count","pkts_per_sec","syn_ack_ratio","distinct_src_ips","rst_count","avg_pkt_size"]
fig, axes = plt.subplots(2,3, figsize=(13,7))
for ax, col in zip(axes.ravel(), key):
    n = df[df.label==0][col]; a = df[df.label==1][col]
    rng = (min(n.min(),a.min()), max(n.max(),a.max()))
    ax.hist(n, bins=30, range=rng, alpha=0.6, label="normal", color=BLUE)
    ax.hist(a, bins=30, range=rng, alpha=0.6, label="attack", color=RED)
    ax.set_title(col); ax.set_yscale("log"); ax.legend(fontsize=8)
fig.suptitle("Feature distributions: normal vs attack (log scale)", fontweight="bold")
plt.tight_layout(); plt.savefig(f"{FIG}/02_feature_distributions.png"); plt.close()

# ---- Figure 3: correlation heatmap ----
plt.figure(figsize=(9,7.5))
corr = df[FEATURES].corr()
im = plt.imshow(corr, cmap="coolwarm", vmin=-1, vmax=1)
plt.colorbar(im, fraction=0.046)
plt.xticks(range(len(FEATURES)), FEATURES, rotation=90, fontsize=7)
plt.yticks(range(len(FEATURES)), FEATURES, fontsize=7)
plt.title("Feature correlation heatmap")
plt.tight_layout(); plt.savefig(f"{FIG}/03_correlation_heatmap.png"); plt.close()

# ---- Figure 4: feature importance (RandomForest) ----
rf_imp = RandomForestClassifier(n_estimators=200, random_state=42).fit(X, y)
imp = pd.Series(rf_imp.feature_importances_, index=FEATURES).sort_values()
plt.figure(figsize=(8,6))
plt.barh(imp.index, imp.values, color="#059669")
plt.title("Feature importance (Random Forest)"); plt.xlabel("importance")
plt.tight_layout(); plt.savefig(f"{FIG}/04_feature_importance.png"); plt.close()
print("\nTop 5 features:", list(imp.sort_values(ascending=False).index[:5]))

# ---- split 70/30 stratified ----
Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=0.30, random_state=42, stratify=y)
print(f"\nSplit: train={len(Xtr)}  test={len(Xte)}  (stratified 70/30)")

# =====================================================================
# TRAIN & COMPARE 7 MODELS
# =====================================================================
print("\n"+"="*60); print("TRAIN & COMPARE 7 MODELS"); print("="*60)

sc = lambda m: make_pipeline(StandardScaler(), m)   # scale-sensitive models
models = {
    "KNN":                 sc(KNeighborsClassifier(n_neighbors=5)),
    "Decision Tree":       DecisionTreeClassifier(random_state=42),
    "Random Forest":       RandomForestClassifier(n_estimators=200, random_state=42),
    "XGBoost":             XGBClassifier(n_estimators=200, max_depth=4,
                                         eval_metric="logloss", verbosity=0),
    "SVM":                 sc(SVC(probability=True)),
    "Logistic Regression": sc(LogisticRegression(max_iter=1000)),
    "Naive Bayes":         GaussianNB(),
}

cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
rows, roc_data, cms = [], {}, {}
for name, m in models.items():
    m.fit(Xtr, ytr)
    t0 = time.time(); pred = m.predict(Xte); infer_ms = (time.time()-t0)*1000/len(Xte)
    cv_rec = cross_val_score(m, X, y, cv=cv, scoring="recall").mean()
    tn, fp, fn, tp = confusion_matrix(yte, pred, labels=[0,1]).ravel()
    fpr = fp/(fp+tn) if (fp+tn) else 0
    rows.append({
        "Model": name,
        "Accuracy":  round(accuracy_score(yte, pred), 4),
        "Precision": round(precision_score(yte, pred, zero_division=0), 4),
        "Recall":    round(recall_score(yte, pred, zero_division=0), 4),
        "F1":        round(f1_score(yte, pred, zero_division=0), 4),
        "FalsePosRate": round(fpr, 4),
        "CV_Recall": round(cv_rec, 4),
        "Detect_ms": round(infer_ms, 4),
    })
    cms[name] = confusion_matrix(yte, pred, labels=[0,1])
    # ROC
    try:
        proba = m.predict_proba(Xte)[:,1]
    except Exception:
        proba = m.decision_function(Xte)
    fprc, tprc, _ = roc_curve(yte, proba)
    roc_data[name] = (fprc, tprc, auc(fprc, tprc))

res = pd.DataFrame(rows).sort_values(["Recall","F1","FalsePosRate"],
                                     ascending=[False,False,True]).reset_index(drop=True)
print("\n"+res.to_string(index=False))
res.to_csv(f"{OUT}/model_comparison.csv", index=False)

# ---- top of the table: highest Recall, then lowest FPR, then fastest ----
# On this data the models tie, so this is only a tie-break on speed. The live
# system uses Random Forest (see ml/train_ids_model.py and the README).
best_name = res.sort_values(["Recall","FalsePosRate","Detect_ms"],
                            ascending=[False,True,True]).iloc[0]["Model"]
print(f"\n>>> Fastest of the top models: {best_name}")

# ---- Figure 5: metric comparison bars ----
plt.figure(figsize=(11,5.5))
metrics = ["Accuracy","Precision","Recall","F1"]
x = np.arange(len(res)); w = 0.2
for i,mt in enumerate(metrics):
    plt.bar(x+i*w, res[mt], w, label=mt)
plt.xticks(x+1.5*w, res["Model"], rotation=20, ha="right")
plt.ylim(0, 1.05); plt.ylabel("score"); plt.legend(ncol=4)
plt.title("Model comparison")
plt.tight_layout(); plt.savefig(f"{FIG}/05_model_comparison.png"); plt.close()

# ---- Figure 6: confusion matrices grid ----
fig, axes = plt.subplots(2,4, figsize=(15,7.5))
for ax,(name,cm) in zip(axes.ravel(), cms.items()):
    im = ax.imshow(cm, cmap="Blues")
    for (r,c),v in np.ndenumerate(cm):
        ax.text(c, r, int(v), ha="center", va="center",
                color="white" if v>cm.max()/2 else "black", fontweight="bold")
    ax.set_title(name, fontsize=10)
    ax.set_xticks([0,1]); ax.set_xticklabels(["N","A"]); ax.set_yticks([0,1]); ax.set_yticklabels(["N","A"])
    ax.set_xlabel("pred"); ax.set_ylabel("true")
for ax in axes.ravel()[len(cms):]: ax.axis("off")
fig.suptitle("Confusion matrices (N=normal, A=attack)", fontweight="bold")
plt.tight_layout(); plt.savefig(f"{FIG}/06_confusion_matrices.png"); plt.close()

# ---- Figure 7: ROC curves ----
plt.figure(figsize=(7,6.5))
for name,(fprc,tprc,a) in roc_data.items():
    plt.plot(fprc, tprc, label=f"{name} (AUC={a:.3f})")
plt.plot([0,1],[0,1],"k--",alpha=0.4)
plt.xlabel("False Positive Rate"); plt.ylabel("True Positive Rate (Recall)")
plt.title("ROC curves"); plt.legend(fontsize=8, loc="lower right")
plt.tight_layout(); plt.savefig(f"{FIG}/07_roc_curves.png"); plt.close()

summary = {"unique_rows": int(len(df)),
           "normal": int((y==0).sum()), "attack": int((y==1).sum()),
           "fastest_top_model": best_name, "deployed_model": "Random Forest",
           "top_features": list(imp.sort_values(ascending=False).index[:5])}
json.dump(summary, open(f"{OUT}/summary.json","w"), indent=2)
print("\nFigures + tables saved in:", OUT)
print("DONE.")
