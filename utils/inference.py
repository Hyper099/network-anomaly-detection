"""
utils/inference.py
------------------
Load the trained artefacts once and classify a Wireshark CSV export flow by flow.
Shared by the Streamlit app (app/streamlit_app.py) and the tests.
"""

from __future__ import annotations

import io
import json
from dataclasses import dataclass
from pathlib import Path

import joblib
import pandas as pd

from utils.feature_engineering import (
    CONFIDENCE_THRESHOLD,
    FEATURE_COLS,
    extract_flow_features,
    preprocess_packets,
)

MODELS_DIR = Path(__file__).resolve().parent.parent / "models"
REQUIRED_COLS = ["No.", "Time", "Source", "Destination", "Protocol", "Length", "Info"]


@dataclass
class Artifacts:
    model: object
    scaler: object
    label_encoder: object
    metadata: dict


def load_artifacts(models_dir: Path = MODELS_DIR) -> Artifacts:
    return Artifacts(
        model=joblib.load(models_dir / "best_model.pkl"),
        scaler=joblib.load(models_dir / "scaler.pkl"),
        label_encoder=joblib.load(models_dir / "label_encoder.pkl"),
        metadata=json.loads((models_dir / "model_metadata.json").read_text()),
    )


def read_wireshark_csv(data: bytes | str | Path) -> pd.DataFrame:
    """Read a Wireshark 'Export Packet Dissections -> As CSV' file."""
    raw = data if isinstance(data, bytes) else Path(data).read_bytes()
    for encoding in ("utf-8", "latin-1"):
        try:
            df = pd.read_csv(io.BytesIO(raw), encoding=encoding, low_memory=False)
            break
        except UnicodeDecodeError:
            continue
    df.columns = [c.strip() for c in df.columns]
    missing = [c for c in REQUIRED_COLS if c not in df.columns]
    if missing:
        raise ValueError(
            f"Missing Wireshark columns: {missing}. Export with the default columns: "
            f"{', '.join(REQUIRED_COLS)}."
        )
    return df[REQUIRED_COLS]


def classify_capture(
    packets: pd.DataFrame,
    artifacts: Artifacts,
    threshold: float = CONFIDENCE_THRESHOLD,
) -> pd.DataFrame:
    """Return one row per flow with the raw prediction, the final label and confidence.

    Predictions below `threshold` % confidence are reported as Benign, so that
    unfamiliar traffic is not confidently mislabelled as an attack.
    """
    flows = extract_flow_features(preprocess_packets(packets), label_col=None)
    if flows.empty:
        return flows
    X = artifacts.scaler.transform(flows[FEATURE_COLS])
    proba = artifacts.model.predict_proba(X)
    raw_labels = artifacts.label_encoder.inverse_transform(proba.argmax(axis=1))
    results = flows.copy()
    results["raw_prediction"] = raw_labels
    results["confidence"] = (proba.max(axis=1) * 100).round(1)
    results["prediction"] = results["raw_prediction"].where(
        results["confidence"] >= threshold, "Benign"
    )
    return results


def summarise(results: pd.DataFrame) -> pd.DataFrame:
    return (
        results.groupby("prediction")
        .agg(flows=("flow_id", "count"), avg_confidence=("confidence", "mean"))
        .assign(share_pct=lambda d: (d["flows"] / d["flows"].sum() * 100).round(1))
        .sort_values("flows", ascending=False)
        .reset_index()
    )
