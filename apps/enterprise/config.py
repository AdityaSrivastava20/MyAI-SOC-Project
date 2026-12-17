"""Enterprise SOC App configuration."""

from __future__ import annotations

import os
from dataclasses import dataclass


@dataclass
class EnterpriseAppConfig:
    app_name: str = "AI-SOC Enterprise SOC"
    port: int = int(os.getenv("ENTERPRISE_APP_PORT", "8002"))
    database_url: str = os.getenv("DATABASE_URL", "sqlite:///./ai_soc.db")


config = EnterpriseAppConfig()
