"""Populate the local Threat Intelligence SQLite cache."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from threat_intelligence.feeds.feed_manager import init_ti_cache

if __name__ == "__main__":
    db_path = init_ti_cache()
    print(f"Threat intelligence cache initialized at {db_path}")
