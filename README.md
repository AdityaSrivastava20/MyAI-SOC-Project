# AI-SOC — AI-Powered Cybersecurity Operations Platform

**Detect • Correlate • Investigate • Protect**

AI-SOC is an end-to-end AI-powered cybersecurity platform delivering both **Personal Security Protection** (URL scanner, phishing email analyzer, safe static malware/file inspection, personal alerts) and **Enterprise Security Operations Center (SOC)** capabilities (multi-tenant log ingestion, anomaly detection, alert classification, graph-based alert correlation, Threat Intelligence & MITRE ATT&CK enrichment, RAG-grounded AI investigation, attack timelines, and structured incident reports).

---

## Architecture Pipeline

```
Security Event ──▶ Data Ingestion ──▶ AI Detection (ML / Rules) ──▶ Alert Classification
     ──▶ Alert Correlation ──▶ Risk Engine ──▶ Threat Intelligence (IOC + MITRE ATT&CK)
     ──▶ AI Investigation (RAG + LLM) ──▶ Incident Report
```

## Quick Start

### 1. Python Environment & Models
```powershell
cd AI-SOC
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt

# Train ML models, load threat intelligence cache, and seed demo data
python scripts/train_models.py
python scripts/load_threat_intel.py
python scripts/seed_database.py
```

### 2. Start Unified Backend API
```powershell
uvicorn backend.main:app --reload --port 8000
```
- API Docs: http://localhost:8000/docs
- Standalone Personal App (`apps.personal.app:app`): port `8001`
- Standalone Enterprise App (`apps.enterprise.app:app`): port `8002`

### 3. Start Frontend
```powershell
cd frontend
npm install
npm run dev
```
- Frontend UI: http://localhost:5173

### 4. Demo Accounts (seeded by `scripts/seed_database.py`)
| Role | Email | Password | Scope |
|------|-------|----------|-------|
| `SUPER_ADMIN` | `superadmin@aisoc.local` | `Admin@12345` | Platform & all organizations |
| `ORGANIZATION_ADMIN` | `orgadmin@acme-corp.local` | `Admin@12345` | Acme Corp tenant |
| `SECURITY_ANALYST` | `analyst@acme-corp.local` | `Analyst@12345` | SOC Console, Alerts, Incidents, Investigation |
| `EMPLOYEE` | `employee@acme-corp.local` | `Employee@12345` | Personal/Employee alerts |
| `INDIVIDUAL_USER` | `alex.user@personal.local` | `User@12345` | Personal Security Dashboard & Scanners |

### 5. Run Tests
```powershell
pytest
```
