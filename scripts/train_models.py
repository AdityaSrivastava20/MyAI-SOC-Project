"""Train and persist all AI-SOC machine learning models and processed feature datasets."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import joblib
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from ai.log_anomaly.autoencoder import TabularAutoencoder
from ai.log_anomaly.isolation_forest import train_isolation_forest
from ai.log_anomaly.preprocessing import ANOMALY_FEATURE_ORDER, build_anomaly_dataframe
from ai.phishing_detection.classifier import train_phishing_classifier
from ai.url_detection.classifier import train_url_classifier
from ai.url_detection.preprocessing import build_feature_dataframe


def train_all() -> dict:
    """Train URL, phishing, and log-anomaly models from data/raw/ and save to ai/models/."""
    raw_dir = ROOT / "data" / "raw"
    processed_dir = ROOT / "data" / "processed"
    models_dir = ROOT / "ai" / "models"
    processed_dir.mkdir(parents=True, exist_ok=True)
    models_dir.mkdir(parents=True, exist_ok=True)

    # 1. URL Detection Model
    urls_df = pd.read_csv(raw_dir / "urls.csv")
    url_feats = build_feature_dataframe(urls_df["url"].tolist())
    url_feats["label"] = urls_df["label"].tolist()
    url_feats.to_csv(processed_dir / "url_features.csv", index=False)
    url_metrics = train_url_classifier(
        urls_df["url"].tolist(),
        urls_df["label"].astype(int).tolist(),
        save_path=models_dir / "url_model.pkl",
    )

    # 2. Phishing Detection Model
    emails_df = pd.read_csv(raw_dir / "phishing_emails.csv")
    texts = [
        f"From: {row['sender']} | Subject: {row['subject']} | {row['body']}"
        for _, row in emails_df.iterrows()
    ]
    phishing_metrics = train_phishing_classifier(
        texts,
        emails_df["label"].astype(int).tolist(),
        save_path=models_dir / "phishing_model.pkl",
    )

    # 3. Log Anomaly Model (Isolation Forest + MLP Autoencoder)
    logs_df = pd.read_csv(raw_dir / "security_logs.csv")
    log_records = logs_df.to_dict(orient="records")
    X_logs = build_anomaly_dataframe(log_records)
    processed_logs = pd.concat([logs_df[["timestamp", "username", "source_ip", "event_type", "label"]], X_logs], axis=1)
    processed_logs.to_csv(processed_dir / "processed_logs.csv", index=False)

    normal_mask = logs_df["label"] == 0
    X_normal = X_logs[normal_mask] if normal_mask.any() else X_logs

    iforest = train_isolation_forest(X_logs[ANOMALY_FEATURE_ORDER], contamination=0.30)
    autoencoder = TabularAutoencoder(hidden_dim=3).fit(X_normal[ANOMALY_FEATURE_ORDER])
    joblib.dump({"iforest": iforest, "autoencoder": autoencoder}, models_dir / "anomaly_model.pkl")

    summary = {
        "url_model": {"samples": url_metrics["samples"], "cv_f1_mean": url_metrics["cv_f1_mean"]},
        "phishing_model": {"samples": phishing_metrics["samples"], "cv_f1_mean": phishing_metrics["cv_f1_mean"]},
        "anomaly_model": {"samples": len(X_logs), "normal_baseline_samples": int(normal_mask.sum())},
    }
    print(json.dumps(summary, indent=2))
    return summary


if __name__ == "__main__":
    train_all()
