"""Application configuration via environment variables."""

from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Runtime settings for the CloudGuard CSPM control plane."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    database_url: str = (
        "postgresql+asyncpg://cloudguard:cloudguard_secret@localhost:5432/cloudguard_db"
    )
    redis_url: str = "redis://localhost:6379/0"
    cloudguard_api_key: str = "cloudguard_dev_key_2026"
    compliance_pass_threshold: float = 80.0
    environment: str = "development"
    log_level: str = "INFO"
    rate_limit_per_minute: int = 120
    cache_ttl_seconds: int = 300


@lru_cache
def get_settings() -> Settings:
    """Return cached application settings instance."""
    return Settings()
