# Literature Review — AI-Driven Security Operations Centers

Modern Security Operations Centers face severe alert fatigue due to high-volume telemetry from endpoints, firewalls, cloud audit trails, and email gateways. Research across SIEM/SOAR architectures highlights four pillars addressed by AI-SOC:

1. **Lexical & Structural URL Classification**: Feature-engineered Random Forest and Gradient Boosted models achieve high precision without needing live browser rendering of malicious pages.
2. **Behavioral Log Anomaly Detection**: Unsupervised models (`IsolationForest` and reconstruction-error Autoencoders) detect zero-day brute force, credential stuffing, and impossible-travel anomalies without brittle static thresholds.
3. **Graph-Based Alert Correlation**: Clustering discrete alerts across shared entities (source IP, target user, host, temporal window) transforms noisy alert streams into actionable multi-stage incidents.
4. **Evidence-Grounded RAG Investigation**: Retrieval-Augmented Generation grounded in internal SOP playbooks and MITRE ATT&CK documentation reduces LLM hallucinations during SOC triage.
