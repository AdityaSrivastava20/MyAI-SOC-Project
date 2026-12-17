# AI-SOC Incident Investigation Standard Operating Procedure (SOP-INV-01)

## Evidence-Grounded Investigation Rules
1. Only cite IP addresses, usernames, hosts, timestamps, and hashes observed in collected evidence.
2. Reconstruct the attack timeline chronologically from initial reconnaissance to post-compromise actions.
3. Cross-reference every external IOC against Threat Intelligence reputation, ASN, and geolocation.
4. Classify incident severity (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`) and assign an owner (`SECURITY_ANALYST` or `ORGANIZATION_ADMIN`).
5. Document containment, eradication, and recovery steps in a structured Incident Report.
