"""Pytest fixtures — isolated temp DB, mocked network, never hit the internet."""

from __future__ import annotations

import os
from collections.abc import Generator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

# Force safe test environment before app imports settings.
os.environ["ENVIRONMENT"] = "test"
os.environ["AUTHORIZED_DOMAINS"] = "example.com,www.example.com,authorized.test"
os.environ["ALLOW_SUBDOMAINS"] = "false"
os.environ["ENABLE_LIVE_HTTP"] = "false"
os.environ["DATABASE_URL"] = "sqlite://"

from app.core.config import reset_settings_cache
from app.database.base import Base
from app.database.session import get_db
from app.main import create_app


@pytest.fixture()
def settings_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ENVIRONMENT", "test")
    monkeypatch.setenv("AUTHORIZED_DOMAINS", "example.com,www.example.com,authorized.test")
    monkeypatch.setenv("ALLOW_SUBDOMAINS", "false")
    monkeypatch.setenv("ENABLE_LIVE_HTTP", "false")
    reset_settings_cache()


@pytest.fixture()
def db_session(settings_env: None) -> Generator[Session, None, None]:
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
        future=True,
    )

    @event.listens_for(engine, "connect")
    def _fk(dbapi_connection, _) -> None:  # type: ignore[no-untyped-def]
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    Base.metadata.create_all(bind=engine)
    SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, future=True)
    session = SessionLocal()
    try:
        yield session
    finally:
        session.close()
        Base.metadata.drop_all(bind=engine)
        engine.dispose()
        reset_settings_cache()


@pytest.fixture()
def client(db_session: Session) -> Generator[TestClient, None, None]:
    app = create_app()

    def _override_db() -> Generator[Session, None, None]:
        try:
            yield db_session
            db_session.commit()
        except Exception:
            db_session.rollback()
            raise

    app.dependency_overrides[get_db] = _override_db
    with TestClient(app) as test_client:
        yield test_client
    app.dependency_overrides.clear()
