"""TF-IDF + LogisticRegression classifier for phishing emails/messages."""

from __future__ import annotations

from pathlib import Path

import joblib
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import cross_val_score
from sklearn.pipeline import Pipeline

from ai.phishing_detection.text_preprocessing import clean_text


def train_phishing_classifier(texts: list[str], labels: list[int], save_path: Path | None = None) -> dict:
    """Train TF-IDF + LogisticRegression phishing detector."""
    cleaned = [clean_text(t) for t in texts]
    pipeline = Pipeline([
        ("tfidf", TfidfVectorizer(ngram_range=(1, 2), max_features=3000)),
        ("clf", LogisticRegression(C=2.0, max_iter=500, random_state=42)),
    ])
    pipeline.fit(cleaned, labels)

    cv_folds = min(5, max(2, min(sum(labels), len(labels) - sum(labels))))
    cv_scores = cross_val_score(pipeline, cleaned, labels, cv=cv_folds, scoring="f1")

    if save_path is not None:
        save_path.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(pipeline, save_path)

    return {
        "model": pipeline,
        "samples": len(texts),
        "cv_f1_mean": round(float(cv_scores.mean()), 4),
    }
