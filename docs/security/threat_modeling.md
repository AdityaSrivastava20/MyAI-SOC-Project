# AI-SOC Threat Modeling (STRIDE)

| Threat Category | Attack Surface | Mitigation in AI-SOC |
|-----------------|----------------|----------------------|
| Spoofing | JWT / Login endpoints | PBKDF2-HMAC-SHA256 salted password hashes, HMAC-SHA256 signed JWTs with expiration |
| Tampering | Uploaded suspicious files | Static-only inspection (`file_analyzer.py`), 5MB upload cap, never executes untrusted payloads |
| Repudiation | Incident & alert triage | Timestamped `Alert`, `Incident`, and `ScanRecord` persistence with user & org attribution |
| Information Disclosure | Multi-tenant queries | `enforce_tenant_access()` isolates all organization data except `SUPER_ADMIN` |
| Denial of Service | Unbounded uploads / log storms | Upload size limits, alert correlation clustering reducing alert noise |
| Elevation of Privilege | RBAC / Prompt Injection | Explicit `require_permission()` checks + RAG prompt-injection sanitizer (`sanitize_untrusted_text`) |
