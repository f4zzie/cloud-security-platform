"""Settings from the environment (prefix ``CSPM_``) or ``.env``. See docs/CONFIGURATION.md."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, IPvAnyNetwork, SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

ROOT = Path(__file__).resolve().parents[2]
MIN_SECRET_LENGTH = 32


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="CSPM_", env_file=".env", extra="ignore")

    environment: Literal["development", "production"] = "production"
    secret_key: SecretStr = SecretStr("")
    database_url: str = "sqlite:///./data/cspm.db"
    host: str = "127.0.0.1"
    port: int = Field(8102, ge=1, le=65535)
    allowed_hosts: list[str] = ["127.0.0.1", "localhost"]
    # Reverse proxies whose X-Forwarded-For is believed. Without one, all clients share its address.
    trusted_proxies: list[IPvAnyNetwork] = []
    frontend_dist: Path = ROOT / "frontend" / "dist"
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"

    session_idle_minutes: int = Field(30, ge=1, le=24 * 60)
    session_absolute_hours: int = Field(12, ge=1, le=24 * 7)
    cookie_secure: bool | None = None  # default: on, except in development
    login_max_failures: int = Field(5, ge=1, le=100)
    login_window_minutes: int = Field(15, ge=1, le=24 * 60)

    max_upload_mb: int = Field(25, ge=1, le=25)  # the JSON reader accepts no more
    live_scans: bool = True  # False hides and refuses collection from real accounts
    choke_points_verified: int = Field(12, ge=1, le=40)
    choke_point_seconds: int = Field(120, ge=1, le=3600)

    @model_validator(mode="after")
    def _check(self) -> Settings:
        secret = self.secret_key.get_secret_value()
        if self.environment == "development" and not secret:
            self.secret_key = SecretStr("development-only-secret-not-for-real-use")
        elif self.environment != "development" and (
            len(secret) < MIN_SECRET_LENGTH or len(set(secret)) < 10 or secret.startswith("development-only")
        ):
            raise ValueError(
                f"CSPM_SECRET_KEY must be a random value of at least {MIN_SECRET_LENGTH} characters "
                "(create one with: cspm generate-secret)"
            )
        if self.cookie_secure is None:
            self.cookie_secure = self.environment != "development"
        return self


@lru_cache
def get_settings() -> Settings:
    return Settings()
