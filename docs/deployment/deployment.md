# Deployment Guide

## Local Development
1. Create Python virtual environment and install `requirements.txt`.
2. Run `python scripts/train_models.py`, `python scripts/load_threat_intel.py`, and `python scripts/seed_database.py`.
3. Start FastAPI backend: `uvicorn backend.main:app --reload --port 8000`.
4. Start Vite frontend: `cd frontend && npm install && npm run dev`.

## Docker Compose
```bash
docker compose up --build
```

## Kubernetes
Apply `docs/deployment/k8s-manifests.yaml` to deploy the backend API and PostgreSQL service.
