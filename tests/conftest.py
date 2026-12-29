"""Shared test setup. The environment variables are set BEFORE the app is
imported, so every test uses a throw-away SQLite file and never touches the
real database."""
import os
import tempfile

os.environ["DATABASE_URL"] = "sqlite:///" + os.path.join(tempfile.mkdtemp(), "test.db")
os.environ["API_KEY"] = "test-key"
os.environ["HEARTBEAT_TIMEOUT_SECONDS"] = "30"
os.environ["UDP_RATE_THRESHOLD_PPS"] = "500"
os.environ["DETECTION_WINDOW_SECONDS"] = "10"
os.environ["ALERT_COOLDOWN_SECONDS"] = "60"

import pytest

KEY = {"X-API-Key": "test-key"}


@pytest.fixture()
def db_session():
    """A database session on freshly created, empty tables."""
    from app import models  # noqa: F401
    from app.database import Base, SessionLocal, engine
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    session = SessionLocal()
    try:
        yield session
    finally:
        session.close()


@pytest.fixture()
def client(db_session):
    """FastAPI test client (empty tables)."""
    from fastapi.testclient import TestClient
    from app.main import app
    with TestClient(app) as c:
        yield c
