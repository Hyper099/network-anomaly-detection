"""
Reproducible training + evaluation for the network anomaly classifier.

    python scripts/train.py                              # public dataset + attack-lab training run -> models/
    python scripts/train.py --no-lab --out models/baseline  # public dataset only (the comparison model)

Steps
1. Load the labelled packets (data/raw_combined.parquet, built by 01_data_loading.ipynb)
   and, unless --no-lab, the attack-lab training captures (lab/captures/train/*.pcap,
   recorded by scripts/run_lab.py; the lab's test run is never used here).
2. Build flow features per capture file with utils/feature_engineering.py
   (fixed protocol vocabulary, deterministic flow ids).
3. Evaluate two ways:
   - random stratified split (comparable to the original notebook), and
   - capture-level StratifiedGroupKFold: every flow of a capture file is either in
     train or in test, so the model cannot memorise capture-specific artefacts.
4. Fit the final model on all flows and save it to models/.

SMOTE is applied to training folds only, and the test fold is never used for
early stopping or model selection.
"""

from __future__ import annotations

import argparse
import json
import sys
import warnings
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from imblearn.over_sampling import SMOTE
from sklearn.metrics import accuracy_score, classification_report, f1_score
from sklearn.model_selection import StratifiedGroupKFold, train_test_split
from sklearn.preprocessing import LabelEncoder, StandardScaler
from xgboost import XGBClassifier

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from scripts.run_lab import SCENARIOS  # noqa: E402
from utils.feature_engineering import (  # noqa: E402
    FEATURE_COLS,
    extract_flow_features,
    preprocess_packets,
)
from utils.pcap import read_pcap  # noqa: E402

warnings.filterwarnings("ignore")
RANDOM_STATE = 42
DATA_DIR = ROOT / "data"
MODELS_DIR = ROOT / "models"
LAB_TRAIN = ROOT / "lab" / "captures" / "train"


def _capture_flows(packets: pd.DataFrame, label: str, src_file: str) -> pd.DataFrame:
    packets = preprocess_packets(packets)
    packets["label"] = label
    flows = extract_flow_features(packets, label_col="label")
    flows["src_file"] = src_file
    return flows


def build_features(with_lab: bool = True) -> pd.DataFrame:
    raw = pd.read_parquet(DATA_DIR / "raw_combined.parquet")
    frames = [
        _capture_flows(grp.drop(columns=["src_file", "label"]), grp["label"].iloc[0], src_file)
        for src_file, grp in raw.groupby("src_file")
    ]
    if with_lab:
        for name, (label, _) in SCENARIOS.items():
            path = LAB_TRAIN / f"{name}.pcap"
            if path.exists():
                frames.append(_capture_flows(read_pcap(path), label, f"lab/train/{name}"))
    features = pd.concat(frames, ignore_index=True)
    features.to_parquet(DATA_DIR / "features.parquet", index=False)
    return features


def make_model(n_classes: int) -> XGBClassifier:
    return XGBClassifier(
        n_estimators=300,
        max_depth=6,
        learning_rate=0.1,
        subsample=0.8,
        colsample_bytree=0.8,
        objective="multi:softprob",
        num_class=n_classes,
        eval_metric="mlogloss",
        n_jobs=-1,
        random_state=RANDOM_STATE,
    )


def fit(X_train: pd.DataFrame, y_train: np.ndarray, n_classes: int):
    scaler = StandardScaler().fit(X_train)
    X_scaled = scaler.transform(X_train)
    min_count = np.bincount(y_train).min()
    if min_count > 1:
        X_scaled, y_train = SMOTE(
            k_neighbors=min(5, min_count - 1), random_state=RANDOM_STATE
        ).fit_resample(X_scaled, y_train)
    model = make_model(n_classes).fit(X_scaled, y_train)
    return scaler, model


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--no-lab", action="store_true", help="train on the public dataset only")
    parser.add_argument("--out", type=Path, default=MODELS_DIR, help="where to save the model")
    args = parser.parse_args()

    print("Building flow features ...")
    features = build_features(with_lab=not args.no_lab)
    n_lab = features["src_file"].str.startswith("lab/").sum()
    print(f"  {len(features):,} flows from {features['src_file'].nunique()} capture files ({n_lab} lab flows)")

    le = LabelEncoder().fit(features["label"])
    X = features[FEATURE_COLS]
    y = le.transform(features["label"])
    groups = features["src_file"].values
    n_classes = len(le.classes_)

    # 1. Random stratified split (same protocol as the original notebook)
    X_tr, X_te, y_tr, y_te = train_test_split(
        X, y, test_size=0.2, stratify=y, random_state=RANDOM_STATE
    )
    scaler, model = fit(X_tr, y_tr, n_classes)
    pred = model.predict(scaler.transform(X_te))
    random_split = {
        "accuracy": round(accuracy_score(y_te, pred), 4),
        "macro_f1": round(f1_score(y_te, pred, average="macro"), 4),
        "test_flows": int(len(y_te)),
    }
    print("\nRandom split:", random_split)
    print(classification_report(y_te, pred, target_names=le.classes_, digits=3))

    # 2. Capture-level grouped cross-validation (no capture in both train and test).
    # A class recorded in a single capture cannot be tested on an unseen capture,
    # so those classes are left out of this evaluation and reported as such.
    files_per_class = features.groupby("label")["src_file"].nunique()
    single_capture = files_per_class[files_per_class < 2].index.tolist()
    mask = ~features["label"].isin(single_capture)
    Xg, yg, gg = X[mask], y[mask.values], groups[mask.values]
    present = np.unique(yg)
    n_splits = min(4, int(files_per_class[files_per_class >= 2].min()))
    cv = StratifiedGroupKFold(n_splits=n_splits, shuffle=True, random_state=RANDOM_STATE)
    fold_acc, fold_f1 = [], []
    all_true, all_pred = [], []
    for train_idx, test_idx in cv.split(Xg, yg, gg):
        scaler_f, model_f = fit(Xg.iloc[train_idx], yg[train_idx], n_classes)
        p = model_f.predict(scaler_f.transform(Xg.iloc[test_idx]))
        fold_acc.append(accuracy_score(yg[test_idx], p))
        fold_f1.append(f1_score(yg[test_idx], p, average="macro", labels=present, zero_division=0))
        all_true.extend(yg[test_idx])
        all_pred.extend(p)
    pooled_f1 = f1_score(all_true, all_pred, average=None, labels=present, zero_division=0)
    group_split = {
        "folds": n_splits,
        "excluded_single_capture_classes": single_capture,
        "accuracy_mean": round(float(np.mean(fold_acc)), 4),
        "macro_f1_mean": round(float(np.mean(fold_f1)), 4),
        "macro_f1_std": round(float(np.std(fold_f1)), 4),
        "per_class_f1": {
            le.classes_[c]: round(float(f), 3) for c, f in zip(present, pooled_f1)
        },
    }
    print("\nCapture-level grouped CV:", json.dumps(group_split, indent=2))
    print(classification_report(all_true, all_pred, labels=present,
                                target_names=le.classes_[present], digits=3, zero_division=0))

    # 3. Final model on all flows
    scaler_final, model_final = fit(X, y, n_classes)
    out = args.out
    out.mkdir(parents=True, exist_ok=True)
    joblib.dump(model_final, out / "best_model.pkl")
    joblib.dump(scaler_final, out / "scaler.pkl")
    joblib.dump(le, out / "label_encoder.pkl")
    metadata = {
        "best_model": "XGBoost",
        "classes": le.classes_.tolist(),
        "feature_cols": FEATURE_COLS,
        "n_flows": int(len(features)),
        "n_capture_files": int(features["src_file"].nunique()),
        "n_lab_flows": int(n_lab),
        "n_lab_captures": int(features.loc[features["src_file"].str.startswith("lab/"), "src_file"].nunique()),
        "class_counts": features["label"].value_counts().to_dict(),
        "random_split": random_split,
        "grouped_cv": group_split,
    }
    (out / "model_metadata.json").write_text(json.dumps(metadata, indent=2))
    print(f"\nSaved model, scaler, label encoder and metadata to {out}")


if __name__ == "__main__":
    main()
