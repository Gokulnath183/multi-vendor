"""Pytest fixtures providing isolated temp SQLite database and FastAPI TestClient."""

import os
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

SAMPLES_DIR = BACKEND_DIR.parent / "sample-configs"


@pytest.fixture()
def test_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    db_file = tmp_path / "test_auditor.db"
    upload_dir = tmp_path / "uploads"
    report_dir = tmp_path / "reports"
    upload_dir.mkdir()
    report_dir.mkdir()

    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db_file}")
    monkeypatch.setenv("UPLOAD_DIR", str(upload_dir))
    monkeypatch.setenv("REPORT_DIR", str(report_dir))
    monkeypatch.setenv("GEMINI_API_KEY", "")
    monkeypatch.setenv("SEED_DEMO_DATA", "true")
    monkeypatch.setenv("SECRET_KEY", "test-secret-key-for-pytest-only-2026")

    from app.config import get_settings

    get_settings.cache_clear()

    # Rebind SQLAlchemy engine to the isolated test DB
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    import app.database as db_mod
    from app.database import Base, get_db

    test_engine = create_engine(
        f"sqlite:///{db_file}",
        connect_args={"check_same_thread": False},
        future=True,
    )
    TestSession = sessionmaker(autocommit=False, autoflush=False, bind=test_engine, future=True)

    monkeypatch.setattr(db_mod, "engine", test_engine)
    monkeypatch.setattr(db_mod, "SessionLocal", TestSession)

    import app.models  # noqa: F401

    Base.metadata.create_all(bind=test_engine)

    from app.seed import seed_demo_data

    with TestSession() as db:
        seed_demo_data(db)

    from app.main import create_app

    app = create_app()

    def _override_get_db():
        db = TestSession()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _override_get_db

    with TestClient(app) as client:
        yield {
            "client": client,
            "db_factory": TestSession,
            "upload_dir": upload_dir,
            "report_dir": report_dir,
            "samples_dir": SAMPLES_DIR,
        }

    test_engine.dispose()
    get_settings.cache_clear()


@pytest.fixture()
def auth_headers(test_env):
    client: TestClient = test_env["client"]
    resp = client.post(
        "/api/auth/login",
        json={"email": "analyst@netsec-audit.com", "password": "AuditSecure!2026"},
    )
    assert resp.status_code == 200, resp.text
    token = resp.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}
