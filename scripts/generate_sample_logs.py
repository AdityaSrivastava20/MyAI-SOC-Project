"""Generate additional synthetic security logs for testing and evaluation."""

from __future__ import annotations

import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def generate_events(count: int = 30) -> list[dict]:
    """Generate a balanced set of normal and suspicious security events."""
    rng = random.Random(42)
    base = datetime(2026, 12, 15, 8, 0, 0, tzinfo=timezone.utc)
    events: list[dict] = []

    normal_users = ["alice", "bob", "charlie", "diana", "evan"]
    attack_ips = ["185.220.101.45", "91.132.147.22", "45.155.205.11"]

    for i in range(count):
        ts = (base + timedelta(minutes=i * 7)).isoformat()
        if i % 4 == 0:
            ip = attack_ips[i % len(attack_ips)]
            events.append({
                "timestamp": ts,
                "source_type": "linux_auth",
                "source_ip": ip,
                "destination_ip": "10.0.1.15",
                "username": "root" if i % 8 == 0 else "deploy",
                "event_type": "failed_login",
                "failed_attempts": rng.randint(12, 42),
                "distinct_ips_24h": rng.randint(4, 9),
                "bytes_transferred": rng.randint(45000, 220000),
                "destination_port": 22,
                "hour_of_day": 2,
                "message": f"Multiple failed SSH login attempts from {ip}",
            })
        else:
            user = normal_users[i % len(normal_users)]
            events.append({
                "timestamp": ts,
                "source_type": "application",
                "source_ip": f"10.0.2.{10 + (i % 30)}",
                "destination_ip": "10.0.1.20",
                "username": user,
                "event_type": "successful_login",
                "failed_attempts": 0,
                "distinct_ips_24h": 1,
                "bytes_transferred": rng.randint(2500, 12000),
                "destination_port": 443,
                "hour_of_day": rng.randint(9, 17),
                "message": f"Normal SSO login for {user}",
            })

    return events


if __name__ == "__main__":
    out_path = ROOT / "data" / "sample" / "generated_events.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    data = generate_events()
    out_path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    print(f"Generated {len(data)} events -> {out_path}")
