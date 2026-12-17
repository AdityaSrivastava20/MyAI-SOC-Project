# AI-SOC Guard — Chrome Extension (Manifest V3)

Role-aware Chrome Extension backed by the AI-SOC FastAPI platform (`http://127.0.0.1:8000`).

## Behavior by User Role

| User Type | Roles | Behavior on Website / Files / Gmail Click |
|-----------|-------|-------------------------------------------|
| **Normal / Personal User** | `INDIVIDUAL_USER`, `EMPLOYEE` | Compact summary popup showing Risk Score (`0-100`), Safety Badge (`SAFE` / `SUSPICIOUS` / `MALICIOUS` / `PHISHING`), and short plain-language advisory. |
| **Enterprise / Organization** | `ORGANIZATION_ADMIN`, `SECURITY_ANALYST`, `SUPER_ADMIN` | Full **Detailed SOC Popup** showing ML/AI detection signals, MITRE ATT&CK Tactic/Technique mapping, Threat Intelligence (WHOIS/domain/IP reputation & IOCs), static file hashes/entropy/YARA rules, and one-click **Escalate to SOC Incident**. |

## Load Unpacked in Google Chrome

1. Ensure the AI-SOC backend is running on `http://127.0.0.1:8000`.
2. Open Chrome and go to `chrome://extensions`.
3. Enable **Developer mode** (top right).
4. Click **Load unpacked** and select:
   `C:\Users\adity\.gemini\antigravity\scratch\AI-SOC\chrome-extension`
5. Pin **AI-SOC Guard**, click its icon, and sign in (or click **Normal User** vs **Organization Admin** / **SOC Analyst** quick-switch buttons).
