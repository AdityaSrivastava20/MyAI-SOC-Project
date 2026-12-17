"""Shared pytest fixtures for AI-SOC backend, AI, and RAG tests."""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from backend.auth.rbac import Role
from backend.database.database import Base, get_db
from backend.main import app
from backend.services.organization_service import create_organization
from backend.services.user_service import register_user


@pytest.fixture()
def test_db_session(tmp_path: Path):
    db_file = tmp_path / "test_ai_soc.db"
    engine = create_engine(f"sqlite:///{db_file.as_posix()}", connect_args={"check_same_thread": False})
    TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    Base.metadata.create_all(bind=engine)
    db = TestingSessionLocal()
    try:
        yield db
    finally:
        db.close()
        engine.dispose()


@pytest.fixture()
def client(test_db_session):
    def override_get_db():
        try:
            yield test_db_session
        finally:
            pass

    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app) as c:
        yield c
    app.dependency_overrides.clear()


@pytest.fixture()
def seeded_users(test_db_session):
    acme = create_organization(test_db_session, "Acme Test", "acme-test")
    nova = create_organization(test_db_session, "Nova Test", "nova-test")
    admin = register_user(test_db_session, "super@test.local", "Super", "Pass1234!", Role.SUPER_ADMIN.value, None)
    analyst = register_user(test_db_session, "analyst@acme.local", "Analyst", "Pass1234!", Role.SECURITY_ANALYST.value, acme.id)
    personal = register_user(test_db_session, "user@personal.local", "Personal", "Pass1234!", Role.INDIVIDUAL_USER.value, None)
    return {"acme": acme, "nova": nova, "super_admin": admin, "analyst": analyst, "personal": personal}
