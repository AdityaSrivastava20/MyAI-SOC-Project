# Research Methodology

AI-SOC evaluates a 4-stage incremental cybersecurity pipeline:
- **Experiment 1**: Standalone ML Detection (`URLPredictor`, `PhishingPredictor`, `AnomalyPredictor`).
- **Experiment 2**: ML Detection + Graph Alert Correlation (`CorrelationEngine`).
- **Experiment 3**: ML Detection + Correlation + Threat Intelligence (`IOC Cache` + `MITRE ATT&CK`).
- **Experiment 4**: ML Detection + Correlation + Threat Intelligence + RAG-Grounded AI Investigation (`IncidentInvestigator`).

Evaluation covers F1 score, precision, recall, alert noise reduction rate, retrieval relevance, and report groundedness.
