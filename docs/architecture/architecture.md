# AI-SOC System Architecture

```mermaid
flowchart TD
    E[Security Events & User Scans] --> I[Multi-Source Ingestion]
    I --> D[AI Detection: URL / Phishing / Malware / Log Anomaly]
    D --> C[Alert Classification & Risk Engine]
    C --> G[Graph Alert Correlation]
    G --> TI[Threat Intelligence: IOC Cache + MITRE ATT&CK]
    TI --> RAG[RAG + AI Investigation]
    RAG --> R[Structured Incident Report & SOC Dashboard]
```
