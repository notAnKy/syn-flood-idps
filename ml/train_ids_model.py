#!/usr/bin/env python3
"""
Train the model used by src/ids.py and src/ips.py.
Random Forest on every row of data/dataset.csv -> models/ids_model.joblib
Run this again if your scikit-learn version differs from requirements.txt.
"""
from pathlib import Path
import joblib, numpy as np, pandas as pd
from sklearn.ensemble import RandomForestClassifier

ROOT = Path(__file__).resolve().parents[1]
df = pd.read_csv(ROOT / "data" / "dataset.csv").replace([np.inf, -np.inf], np.nan).dropna()
FEATURES = [c for c in df.columns if c != "label"]
model = RandomForestClassifier(n_estimators=200, random_state=42).fit(df[FEATURES], df["label"])
out = ROOT / "models" / "ids_model.joblib"
out.parent.mkdir(exist_ok=True)
joblib.dump({"model": model, "features": FEATURES, "window": 1.0}, out)
print(f"Trained on {len(df)} windows. Saved {out}")
