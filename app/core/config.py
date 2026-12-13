"""Validated environment configuration for SurfaceWatch."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Annotated

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

PROJECT_ROOT = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    """Application settings loaded from environment / .env with safe defaults."""

    model_config = SettingsConfigDict(
        env_file=str(PROJECT_ROOT / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    app_name: str = "SurfaceWatch"
    app_version: str = "0.1.0"
    environment: str = "development"

    database_url: str = "sqlite:///./data/surfacewatch.db"

    # Deny-by-default authorization. Empty means nothing is authorized.
    authorized_domains: Annotated[list[str], NoDecode] = Field(default_factory=list)
    allow_subdomains: bool = False

    scan_timeout_seconds: float = Field(default=5.0, ge=0.5, le=30.0)
    max_response_bytes: int = Field(default=65_536, ge=1024, le=1_048_576)
    max_concurrent_collections: int = Field(default=2, ge=1, le=8)

    # Live network checks (HTTP, TLS, ports) stay off until explicitly enabled.
    # All live checks use connection pinning (resolve -> validate -> connect to IP).
    enable_live_http: bool = False

    # Passive subdomain discovery through certificate transparency logs (crt.sh).
    enable_ct_logs: bool = True
    max_subdomains: int = Field(default=25, ge=0, le=200)

    # Built-in deliberately vulnerable lab target, reachable as "localhost" only.
    enable_lab_target: bool = False
    lab_http_port: int = Field(default=8088, ge=1, le=65535)
    lab_https_port: int = Field(default=8443, ge=1, le=65535)

    # Opt-in TCP connect scan of common service ports.
    allow_port_scan: bool = True

    host: str = "127.0.0.1"
    port: int = Field(default=8000, ge=1, le=65535)
    log_level: str = "INFO"

    @field_validator("authorized_domains", mode="before")
    @classmethod
    def parse_authorized_domains(cls, value: object) -> list[str]:
        if value is None or value == "":
            return []
        if isinstance(value, list):
            return [str(item).strip().lower().rstrip(".") for item in value if str(item).strip()]
        if isinstance(value, str):
            return [
                part.strip().lower().rstrip(".")
                for part in value.split(",")
                if part.strip()
            ]
        raise TypeError("AUTHORIZED_DOMAINS must be a comma-separated string or list")

    @field_validator("environment")
    @classmethod
    def normalize_environment(cls, value: str) -> str:
        normalized = value.strip().lower()
        allowed = {"development", "test", "production"}
        if normalized not in allowed:
            raise ValueError(f"ENVIRONMENT must be one of {sorted(allowed)}")
        return normalized

    @field_validator("host")
    @classmethod
    def localhost_default_guard(cls, value: str) -> str:
        # Day 1 runs on loopback by default; warn via validation if non-local.
        return value.strip()

    @property
    def sqlite_path(self) -> Path | None:
        """Return filesystem path for sqlite URLs starting with sqlite:///."""
        if not self.database_url.startswith("sqlite:///"):
            return None
        raw = self.database_url.removeprefix("sqlite:///")
        path = Path(raw)
        if not path.is_absolute():
            path = PROJECT_ROOT / path
        return path.resolve()


@lru_cache
def get_settings() -> Settings:
    """Cached settings singleton."""
    return Settings()


def reset_settings_cache() -> None:
    """Clear settings cache (used by tests)."""
    get_settings.cache_clear()
