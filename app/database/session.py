"""Engine and session factories."""

from __future__ import annotations

from collections.abc import Generator
from functools import lru_cache

from sqlalchemy import create_engine, event
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.config import get_settings


@lru_cache
def get_engine(database_url: str | None = None) -> Engine:
    """Create (cached) SQLAlchemy engine for the configured database."""
    settings = get_settings()
    url = database_url or settings.database_url
    connect_args = {}
    if url.startswith("sqlite"):
        connect_args["check_same_thread"] = False
        # Ensure parent directory exists for file-backed sqlite.
        sqlite_path = settings.sqlite_path if database_url is None else None
        if sqlite_path is not None:
            sqlite_path.parent.mkdir(parents=True, exist_ok=True)

    engine_kwargs: dict = {}
    if url in {"sqlite://", "sqlite:///:memory:"}:
        # One shared connection, otherwise every pooled connection (and every worker
        # thread) would see its own empty in-memory database.
        engine_kwargs["poolclass"] = StaticPool
    engine = create_engine(url, connect_args=connect_args, future=True, **engine_kwargs)

    if url.startswith("sqlite"):

        @event.listens_for(engine, "connect")
        def _set_sqlite_pragma(dbapi_connection, _connection_record) -> None:  # type: ignore[no-untyped-def]
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.close()

    return engine


@lru_cache
def get_session_factory(database_url: str | None = None) -> sessionmaker[Session]:
    """Return a sessionmaker bound to the engine."""
    return sessionmaker(
        # Call without an argument when using the default URL: lru_cache treats
        # get_engine() and get_engine(None) as different keys (two engines).
        bind=get_engine(database_url) if database_url else get_engine(),
        autoflush=False,
        autocommit=False,
        expire_on_commit=False,
        future=True,
    )


def get_db() -> Generator[Session, None, None]:
    """FastAPI dependency that yields a DB session."""
    session_local = get_session_factory()
    session = session_local()
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


def reset_engine_cache() -> None:
    """Clear engine/session caches (tests)."""
    get_session_factory.cache_clear()
    get_engine.cache_clear()
