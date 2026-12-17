#!/usr/bin/env bash
set -euo pipefail

python scripts/train_models.py
python scripts/load_threat_intel.py
docker compose up --build -d
echo "AI-SOC stack deployed."
