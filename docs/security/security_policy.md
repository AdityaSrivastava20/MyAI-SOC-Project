# AI-SOC Security Policy

1. **Authorized Defensive Use Only**: AI-SOC must only monitor, analyze, and protect systems with explicit owner authorization.
2. **Static Malware Handling**: Suspicious binaries and scripts are inspected purely via cryptographic hashing, magic-byte inspection, entropy calculation, and YARA pattern matching.
3. **Secret Management**: Secrets (`JWT_SECRET`, `LLM_API_KEY`, `VIRUSTOTAL_API_KEY`) must be injected via environment variables and never committed to git.
4. **Tenant Isolation**: Every enterprise resource (`Device`, `Alert`, `Incident`, `Notification`) is scoped by `organization_id`.
