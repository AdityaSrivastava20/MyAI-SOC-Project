# Experiments Configuration

| Experiment | Modules Enabled | Primary Metrics |
|------------|-----------------|-----------------|
| Exp-1 | `ai/url_detection`, `ai/phishing_detection`, `ai/log_anomaly` | Precision, Recall, F1, ROC-AUC |
| Exp-2 | Exp-1 + `ai/alert_correlation` | Alert Noise Reduction Rate (%) |
| Exp-3 | Exp-2 + `threat_intelligence` | IOC Match Coverage, MITRE Mapping Coverage |
| Exp-4 | Exp-3 + `rag` + `investigation` | Top-K Retrieval Score, Groundedness |
