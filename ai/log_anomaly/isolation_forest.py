"""Isolation Forest model for unsupervised/semi-supervised log anomaly detection."""

from __future__ import annotations

from pathlib import Path

import joblib
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler


def train_isolation_forest(X: pd.DataFrame, contamination: float = 0.25, save_path: Path | None = None) -> Pipeline:
    """Train a StandardScaler + IsolationForest pipeline."""
    pipeline = Pipeline([
        ("scaler", StandardScaler()),
        ("iforest", IsolationForest(n_estimators=120, contamination=contamination, random_state=42)),
    ])
    pipeline.fit(X)
    if save_path is not None:
        save_path.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(pipeline, save_path)
    return pipeline
