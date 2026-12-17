# Brute Force & Credential Access Playbook (SOP-SEC-01)

## Detection Indicators
- Repeated failed SSH or SSO login attempts (>= 10 failures in 5 minutes).
- Multiple invalid usernames (`root`, `admin`, `test`) from a single external IP.
- Subsequent `successful_login` from the same attacking IP (credential compromise confirmation).

## MITRE ATT&CK Mapping
- **T1110.001**: Brute Force - Password Guessing
- **T1078**: Valid Accounts (when followed by successful login)
- **T1059.004**: Command and Scripting Interpreter (post-auth shell execution)

## Immediate Containment Actions
1. Block offending source IP at perimeter firewall and WAF.
2. Disable or force-reset password and revoke active sessions for compromised user account.
3. Inspect `auditd` and bash history for downloaded payloads (`curl`, `wget`) or persistence (`cron`, SSH keys).
4. Enable MFA enforcement and restrict SSH to VPN/bastion hosts only.
