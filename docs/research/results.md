# Evaluation Results Summary

- **URL Classifier (RandomForest, 5-fold CV)**: `F1 = 0.9600` on `data/raw/urls.csv` (`30` curated samples).
- **Phishing Classifier (TF-IDF + LogisticRegression)**: `cv_f1_mean = 0.7667` on `data/raw/phishing_emails.csv` (`16` samples), boosted at runtime with URL inspection and urgency/credential signals.
- **Alert Correlation Engine**: Reduces 4 discrete brute-force kill-chain alerts (`port_scan` -> `failed_login` -> `successful_login` -> `suspicious_command`) into 1 unified incident (`75.0%` alert noise reduction).
- **RAG Playbook Retrieval**: Correctly ranks `SOP-SEC-01` for brute-force queries and `SOP-SEC-02` for phishing queries.
