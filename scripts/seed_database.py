"""Seed realistic multi-tenant organizations, users, devices, alerts, scans, and correlated incidents."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from backend.auth.rbac import Role
from backend.database.database import SessionLocal, init_db
from backend.database.models import Device, Organization, User
from backend.services.alert_service import process_security_event
from backend.services.incident_service import correlate_open_alerts_into_incidents
from backend.services.organization_service import create_organization
from backend.services.scanner_service import run_phishing_scan, run_url_scan
from backend.services.user_service import register_user
from threat_intelligence.feeds.feed_manager import init_ti_cache


def seed() -> None:
    init_db()
    init_ti_cache()
    db = SessionLocal()
    try:
        if db.query(Organization).count() > 0:
            print("Database already seeded.")
            return

        acme = create_organization(db, name="Acme Global Corp", slug="acme-corp", plan_tier="enterprise")
        nova = create_organization(db, name="Nova FinTech Ltd", slug="nova-fintech", plan_tier="enterprise")

        super_admin = register_user(db, "superadmin@aisoc.local", "Platform Super Admin", "Admin@12345", Role.SUPER_ADMIN.value, None)
        org_admin = register_user(db, "orgadmin@acme-corp.local", "Maya Lin (Org Admin)", "Admin@12345", Role.ORGANIZATION_ADMIN.value, acme.id)
        analyst = register_user(db, "analyst@acme-corp.local", "Elena Vance (SOC Analyst)", "Analyst@12345", Role.SECURITY_ANALYST.value, acme.id)
        employee = register_user(db, "employee@acme-corp.local", "David Kim (Employee)", "Employee@12345", Role.EMPLOYEE.value, acme.id)
        personal_user = register_user(db, "alex.user@personal.local", "Alex Mercer", "User@12345", Role.INDIVIDUAL_USER.value, None)
        register_user(db, "analyst@nova-fintech.local", "Nova Analyst", "Analyst@12345", Role.SECURITY_ANALYST.value, nova.id)

        devices = [
            Device(organization_id=acme.id, hostname="prod-auth-01", ip_address="10.0.1.15", os_type="Ubuntu 24.04", status="at_risk", risk_score=82),
            Device(organization_id=acme.id, hostname="eng-ws-042", ip_address="10.0.2.42", os_type="Windows 11", status="protected", risk_score=12),
            Device(organization_id=acme.id, hostname="k8s-ingress-01", ip_address="10.0.3.10", os_type="Debian 12", status="protected", risk_score=18),
            Device(organization_id=nova.id, hostname="nova-core-db", ip_address="172.16.1.10", os_type="RHEL 9", status="protected", risk_score=9),
        ]
        db.add_all(devices)
        db.commit()

        # Ingest sample brute-force kill-chain scenario for Acme Corp
        brute_data = json.loads((ROOT / "data" / "sample" / "brute_force.json").read_text(encoding="utf-8"))
        for ev in brute_data["events"]:
            process_security_event(db, ev, organization_id=acme.id, user_id=analyst.id)

        # Ingest suspicious cloud login scenario for Acme Corp
        cloud_data = json.loads((ROOT / "data" / "sample" / "suspicious_login.json").read_text(encoding="utf-8"))
        for ev in cloud_data["events"]:
            process_security_event(db, ev, organization_id=acme.id, user_id=analyst.id)

        # Correlate open alerts into incidents with AI + RAG investigation
        incidents = correlate_open_alerts_into_incidents(db, organization_id=acme.id)

        # Seed personal scans for Alex Mercer
        run_url_scan(db, "http://secure-login-example.xyz/verify/account", user_id=personal_user.id)
        run_url_scan(db, "https://github.com/fastapi/fastapi", user_id=personal_user.id)
        run_phishing_scan(
            db,
            subject="URGENT: Verify Your Corporate Account Immediately",
            body="Click http://secure-login-example.xyz/verify/account within 2 hours or access will be suspended.",
            sender="security@micros0ft-verify.xyz",
            user_id=personal_user.id,
        )

        print(
            f"Seeded organizations={db.query(Organization).count()}, users={db.query(User).count()}, "
            f"incidents={len(incidents)}, super_admin={super_admin.email}, org_admin={org_admin.email}, employee={employee.email}"
        )
    finally:
        db.close()


if __name__ == "__main__":
    seed()
