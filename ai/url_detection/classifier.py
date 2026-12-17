"""Trainable scikit-learn URL maliciousness classifier."""

from __future__ import annotations

from pathlib import Path

import joblib
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import cross_val_score
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from ai.url_detection.preprocessing import build_feature_dataframe


def train_url_classifier(urls: list[str], labels: list[int], save_path: Path | None = None) -> dict:
    """Train a RandomForest URL detection pipeline and optionally persist it."""
    X = build_feature_dataframe(urls)
    pipeline = Pipeline([
        ("scaler", StandardScaler()),
        ("clf", RandomForestClassifier(n_estimators=150, max_depth=10, random_state=42)),
    ])
    pipeline.fit(X, labels)

    cv_folds = min(5, max(2, min(sum(labels), len(labels) - sum(labels))))
    cv_scores = cross_val_score(pipeline, X, labels, cv=cv_folds, scoring="f1")

    if save_path is not None:
        save_path.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(pipeline, save_path)

    return {
        "model": pipeline,
        "samples": len(urls),
        "cv_f1_mean": round(float(cv_scores.mean()), 4),
    }
