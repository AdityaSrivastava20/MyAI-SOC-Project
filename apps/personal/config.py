"""Personal Security App configuration."""

from __future__ import annotations

import os
from dataclasses import dataclass


@dataclass
class PersonalAppConfig:
    app_name: str = "AI-SOC Personal Security"
    port: int = int(os.getenv("PERSONAL_APP_PORT", "8001"))
    database_url: str = os.getenv("DATABASE_URL", "sqlite:///./ai_soc.db")


config = PersonalAppConfig()
