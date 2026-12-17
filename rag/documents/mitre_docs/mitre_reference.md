# MITRE ATT&CK Quick Reference for SOC Triage

- **TA0007 Discovery / T1046 Network Service Discovery**: Adversaries scan ports (21, 22, 80, 443, 3389) to identify exposed services before exploitation.
- **TA0006 Credential Access / T1110 Brute Force**: High-volume authentication failures targeting SSH, RDP, or cloud IAM consoles.
- **TA0001 Initial Access / T1078 Valid Accounts**: Compromised credentials used to authenticate legitimately; look for off-hours logins and impossible travel.
- **TA0002 Execution / T1059 Command and Scripting Interpreter**: Post-compromise execution of `curl | bash`, encoded PowerShell, or reverse shells.
- **TA0004 Privilege Escalation / T1098 Account Manipulation**: Attaching `AdministratorAccess` or modifying IAM roles/SSH keys.
- **TA0040 Impact / T1498 Network Denial of Service**: Volumetric traffic floods exhausting bandwidth or service availability.
