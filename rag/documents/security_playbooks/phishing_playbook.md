# Phishing & Malicious URL Playbook (SOP-SEC-02)

## Detection Indicators
- Emails containing urgent account-suspension or payroll/wire-transfer coercion.
- Lookalike sender domains (typosquatting such as `micros0ft`, `paypa1`) or high-risk TLDs (`.xyz`, `.tk`, `.ml`, `.top`).
- Embedded URLs with credential keywords (`verify`, `login`, `signin`, `token`) or raw IP addresses.

## MITRE ATT&CK Mapping
- **T1566.002**: Phishing - Spearphishing Link
- **T1598**: Phishing for Information

## Containment & Remediation
1. Quarantine email across all organization mailboxes and block sender domain.
2. Add malicious URL/domain to DNS sinkhole and secure web gateway blocklist.
3. Identify any users who clicked the link; reset credentials and revoke OAuth/SSO tokens.
4. Notify affected user via Personal Security Alert with clear advisory.
