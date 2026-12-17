# AI-SOC — AI-Powered Cybersecurity Operations Platform

**Detect • Correlate • Investigate • Protect**

**AI-SOC** is an end-to-end, multi-tenant cybersecurity platform that unifies **Personal Security Protection** (URL scanner, Gmail/email phishing detection, static file malware inspection, and a role-aware Chrome Extension) with **Enterprise Security Operations Center (SOC)** capabilities (log anomaly detection, alert classification, graph-based alert correlation, Threat Intelligence & MITRE ATT&CK enrichment, RAG-grounded AI investigation, attack timelines, and automated incident reports).

---

## Architecture Pipeline

```text
Security Event (Website / Gmail / File / System / Cloud / Network Logs)
      │
      ▼
┌──────────────────────┐
│    Data Ingestion    │  Syslog, Windows, Linux auditd, Firewall, Nginx/Apache, CloudTrail, Chrome Extension
└──────────┬───────────┘
           ▼
┌──────────────────────┐
│     AI Detection     │  URL ML + Heuristics, Phishing NLP, Static YARA/Entropy, Isolation Forest + Autoencoder
└──────────┬───────────┘
           ▼
┌──────────────────────┐
│ Alert Classification │  NORMAL / LOW / MEDIUM / HIGH / CRITICAL + Attack Category
└──────────┬───────────┘
           ▼
┌──────────────────────┐
│  Alert Correlation   │  Graph clustering & time-window correlation into unified Incidents
└──────────┬───────────┘
           ▼
┌──────────────────────┐
│     Risk Engine      │  Weighted risk scoring (0–100) & confidence calibration
└──────────┬───────────┘
           ▼
┌──────────────────────┐
│ Threat Intelligence  │  IOC extraction (IP/Domain/URL/Hash/Email) + WHOIS/DNS/OTX/VT + MITRE ATT&CK Mapping
└──────────┬───────────┘
           ▼
┌──────────────────────┐
│   AI Investigation   │  Prompt-injection-safe RAG retrieval over SOPs & Playbooks + Grounded Summary
└──────────┬───────────┘
           ▼
┌──────────────────────┐
│   Incident Report    │  Chronological Attack Timeline + Structured Markdown & JSON Report
└──────────────────────┘
```

---

## Platform Screenshots

### 1. Personal Protection Mode

#### Personal Security Dashboard (`/personal`)
Clean overview of personal security status, suspicious URLs, phishing messages, static file alerts, and quick access to scanners.

![Personal Security Dashboard](docs/screenshots/01_personal_dashboard.png)

#### URL & Phishing Scanner (`/personal/url-scanner`)
ML + Threat Intelligence URL inspection detecting malicious domains (`secure-login-example.xyz` scored `92 / 100 MALICIOUS` with `93%` confidence and explainable triggers).

![Personal URL & Phishing Scanner](docs/screenshots/02_personal_url_scanner.png)

#### Static Malware & File Scanner (`/personal/file-scanner`)
Defensive static-only inspection (`STATIC_ONLY_NO_EXECUTION`) computing SHA-256 hashes, magic-byte header checks, Shannon entropy, and YARA signatures without executing untrusted files.

![Static Malware & File Scanner](docs/screenshots/03_personal_file_scanner.png)

---

### 2. Enterprise SOC Mode

#### Enterprise SOC Dashboard (`/enterprise`)
Multi-tenant organization telemetry showing total security events, active alerts, severity distribution, and critical correlated incidents.

![Enterprise SOC Dashboard](docs/screenshots/04_enterprise_dashboard.png)

#### Enterprise Security Alerts (`/enterprise/alerts`)
Real-time alert triage queue classified by severity (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `NORMAL`), attack category, and affected users/hosts.

![Enterprise Security Alerts](docs/screenshots/05_enterprise_alerts.png)

#### Correlated Incidents & Attack Stages (`/enterprise/incidents`)
Alert correlation engine grouping multi-stage events (e.g., `Reconnaissance / Port Scanning -> Execution / Suspicious Command` in `INCIDENT-1022` and `Credential Access / Brute Force -> Privilege Escalation` in `INCIDENT-1021`).

![Enterprise Correlated Incidents](docs/screenshots/06_enterprise_incidents.png)

#### RAG + AI Investigation & Incident Report (`/enterprise/investigation`)
Evidence-grounded AI investigation displaying MITRE ATT&CK mapping (`TA0001 Initial Access -> T1566 Phishing`), retrieved security SOPs with relevance scores, attack timeline, entity graph, and structured Markdown incident report.

![RAG & AI Investigation Console](docs/screenshots/07_enterprise_rag_investigation.png)

---

### 3. Role-Aware Chrome Extension (`chrome-extension/`)

AI-SOC includes a **Manifest V3 Chrome Extension** that automatically checks websites, external link clicks, browser file downloads, and Gmail messages (`mail.google.com`) with role-aware glassmorphism notifications:

- **Safe Targets**: Displays a non-intrusive **bottom-right transparent glass toast**.
- **Dangerous / Suspicious Targets**: Blocks navigation and displays a **center-screen transparent glass warning** (`content_overlay.js` / `warning.html`):
  - **Normal User (`INDIVIDUAL_USER`, `EMPLOYEE`)**: Plain-language risk meter, simple advisory, **Go Back Safely**, and **Open Anyway (Risky)**.
  - **Enterprise / Organization (`SECURITY_ANALYST`, `ORGANIZATION_ADMIN`, `SUPER_ADMIN`)**: Full AI detection signals, MITRE ATT&CK mapping, Threat Intelligence & IOCs, static file telemetry, **Escalate to SOC Incident**, and **Open SOC Console**.

![Chrome Extension Center Transparent Glass Warning](docs/screenshots/09_chrome_extension_glass_warning.jpg)

---

### 4. Interactive Backend API (`/docs`)

FastAPI backend exposing authentication, scanners, Chrome extension endpoints, multi-tenant alerts/incidents, RAG investigation, and reporting APIs (`43` documented operations).

![FastAPI Swagger API Documentation](docs/screenshots/08_api_swagger_docs.png)

---

## Core Capabilities

| Module | Details |
|---|---|
| **URL Detection** (`ai/url_detection/`) | Extracts 23 structural & lexical features (length, entropy, special characters, subdomains, high-risk TLDs, brand impersonation, HTTP/redirect signals) combined with scikit-learn ML probability and local Threat Intelligence domain reputation. |
| **Phishing Detection** (`ai/phishing_detection/`) | Parses email sender, subject, body, and embedded links using text preprocessing, NLP urgency/credential cues, and URL risk aggregation. |
| **Static Malware Analysis** (`ai/malware_detection/`) | Non-executing inspection (`STATIC_ONLY_NO_EXECUTION`) computing hashes, magic-byte mismatches (e.g., PE executable disguised as `.pdf`), byte entropy, and YARA rules. |
| **Log Anomaly Detection** (`ai/log_anomaly/`) | Combines **Isolation Forest** and a **Tabular Autoencoder** to detect abnormal login bursts, multi-IP access, and suspicious host activity. |
| **Alert Correlation & Timeline** (`ai/alert_correlation/`, `investigation/`) | Graph-similarity clustering groups related alerts into unified Incidents (`INCIDENT-XXXX`) with ordered attack timelines. |
| **Threat Intelligence & MITRE ATT&CK** (`threat_intelligence/`) | Extracts IPs, domains, URLs, file hashes, and email indicators; enriches with local TI cache, WHOIS/DNS/OTX/VirusTotal connectors; maps to MITRE ATT&CK Tactics & Techniques. |
| **RAG Cybersecurity Assistant** (`rag/`) | Chunks and indexes SOPs, MITRE docs, and playbooks into a vector collection with prompt-injection sanitization (`sanitize_untrusted_text`) and lexical+semantic reranking. |

---

## Authentication, RBAC & Multi-Tenancy

AI-SOC enforces Role-Based Access Control (`backend/auth/rbac.py`) and tenant scoping (`organization_id`):

| Role | Access & Extension View |
|---|---|
| `SUPER_ADMIN` | Platform-wide configuration, all organizations, full Enterprise SOC popup |
| `ORGANIZATION_ADMIN` | Tenant users, devices, security policies, alerts, incidents, Enterprise SOC popup |
| `SECURITY_ANALYST` | Alerts, incidents, RAG investigation, Threat Intelligence, reports, Enterprise SOC popup |
| `EMPLOYEE` | Personal/employee alerts and compact Normal User extension popup |
| `INDIVIDUAL_USER` | Personal dashboard, URL/file scanners, and compact Normal User extension popup |

---

## Project Structure

```text
AI-SOC/
├── ai/                        # ML models & detectors (URL, Phishing, Malware, Log Anomaly, Risk Engine)
├── apps/                      # Standalone Personal (:8001) and Enterprise (:8002) FastAPI routers
├── backend/                   # Unified FastAPI API, Auth/RBAC, SQLAlchemy models & services
├── chrome-extension/          # Manifest V3 extension (popup, content scripts, glass overlay, warning.html)
├── data/                      # Raw & processed datasets, sample kill-chain JSONs, local TI SQLite cache
├── docs/                      # Architecture, security, research, deployment specs & screenshots/
├── frontend/                  # React + TypeScript + Vite + Tailwind CSS + 3D Cyber Canvas UI
├── ingestion/                 # Parsers for Syslog, Windows, Linux auditd/auth, Firewall, Nginx/Apache, CloudTrail
├── investigation/             # Evidence collector, relationship correlation, timeline builder, report generator
├── notebooks/                 # Exploratory & model-training Jupyter notebooks
├── rag/                       # Security playbooks, MITRE docs, chunker, embeddings, vector store, retriever
├── scripts/                   # train_models.py, load_threat_intel.py, seed_database.py, deploy_stack.sh
├── tests/                     # Pytest suite (AI, Backend, Extension API, RAG)
├── threat_intelligence/       # IOC extractors, MITRE ATT&CK mapper, WHOIS/DNS/OTX/VirusTotal enrichment
├── docker-compose.yml         # Multi-container Postgres + Backend + Personal/Enterprise apps + Frontend
├── Dockerfile
└── requirements.txt
```

---

## Technology Stack

- **Backend**: Python 3.12, FastAPI, Pydantic, SQLAlchemy, SQLite / PostgreSQL, WebSockets, HS256 JWT + PBKDF2-SHA256
- **Frontend**: React 18, TypeScript, Vite 6, Tailwind CSS v4, Lucide Icons, HTML5 Canvas 3D Cyber Shield
- **AI / ML & RAG**: Scikit-learn (Logistic/TF-IDF, Isolation Forest, MLP Autoencoder), Pandas, NumPy, Joblib, SQLite Vector Store + Reranker
- **Chrome Extension**: Manifest V3, Service Worker (`background.js`), Glassmorphism Content Overlays, Gmail Observer (`content_gmail.js`)
- **DevOps**: Docker, Docker Compose, Kubernetes Manifests (`docs/deployment/k8s-manifests.yaml`)

---

## Installation & Quick Start

### 1. Create Virtual Environment & Install Dependencies
```powershell
cd E:\AI-SOC
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

### 2. Train Models, Load Threat Intel & Seed Database
```powershell
python scripts/train_models.py
python scripts/load_threat_intel.py
python scripts/seed_database.py
```

### 3. Start Backend Server (Port `8000`)
```powershell
python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
```
- Swagger API Docs: `http://127.0.0.1:8000/docs`

### 4. Start Frontend Server (Port `5173`)
```powershell
cd E:\AI-SOC\frontend
npm install
npx vite --host 127.0.0.1 --port 5173
```
- Web App: `http://127.0.0.1:5173/`

### 5. Load the Chrome Extension
1. Open `chrome://extensions/` in Google Chrome and enable **Developer mode**.
2. Click **Load unpacked** and select `E:\AI-SOC\chrome-extension`.
3. Pin **AI-SOC Guard** and sign in with any demo account below (or browse directly with local fallback detection active).

### 6. Demo Accounts
| Role | Email | Password | Experience |
|---|---|---|---|
| `INDIVIDUAL_USER` | `alex.user@personal.local` | `User@12345` | Personal Dashboard & Normal Extension View |
| `EMPLOYEE` | `employee@acme-corp.local` | `Employee@12345` | Employee Personal Alerts & Normal View |
| `SECURITY_ANALYST` | `analyst@acme-corp.local` | `Analyst@12345` | Full SOC Console & Enterprise Extension View |
| `ORGANIZATION_ADMIN` | `orgadmin@acme-corp.local` | `Admin@12345` | Acme Corp Admin & Enterprise Extension View |
| `SUPER_ADMIN` | `superadmin@aisoc.local` | `Admin@12345` | Platform & Multi-Tenant Admin |

---

## Testing

```powershell
cd E:\AI-SOC
.\venv\Scripts\Activate.ps1
pytest -q
```

---

## Docker Deployment

```bash
docker compose up --build
```

---

## Responsible Use
AI-SOC is built strictly for **defensive cybersecurity, security monitoring, education, and authorized testing**. Untrusted files are inspected statically without execution (`STATIC_ONLY_NO_EXECUTION`). Do not monitor or scan systems without proper authorization.
