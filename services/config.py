"""Shared application configuration via pydantic-settings."""
from __future__ import annotations

from functools import lru_cache
from typing import Literal

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
    )

    # App
    app_env: Literal["development", "staging", "production"] = "development"
    app_secret_key: str = "dev-secret"
    log_level: str = "INFO"

    # API
    api_host: str = "0.0.0.0"
    api_port: int = 8000
    api_workers: int = 4

    # Redis
    redis_host: str = "localhost"
    redis_port: int = 6379
    redis_password: str = ""
    redis_db: int = 0
    redis_ttl_seconds: int = 86400

    # Postgres
    postgres_host: str = "localhost"
    postgres_port: int = 5432
    postgres_db: str = "ato_fraud"
    postgres_user: str = "ato"
    postgres_password: str = "change-me"

    @property
    def postgres_dsn(self) -> str:
        return (
            f"postgresql+asyncpg://{self.postgres_user}:{self.postgres_password}"
            f"@{self.postgres_host}:{self.postgres_port}/{self.postgres_db}"
        )

    # Kafka
    kafka_brokers: str = "localhost:9092"
    kafka_topic_login_events: str = "auth.login.events"
    kafka_topic_decisions: str = "ato.decisions"
    kafka_consumer_group: str = "ato-scorer"

    # ML
    model_path: str = "ml/serving/models/ato_model.onnx"
    model_version: str = "v1.0.0"
    model_score_threshold_block: float = 0.70
    model_score_threshold_challenge: float = 0.40

    @field_validator("model_score_threshold_block", "model_score_threshold_challenge")
    @classmethod
    def threshold_range(cls, v: float) -> float:
        if not 0.0 <= v <= 1.0:
            raise ValueError("Threshold must be between 0 and 1")
        return v

    # Enrichment
    maxmind_db_path: str = "/data/GeoLite2-City.mmdb"
    vpn_blocklist_url: str = "https://raw.githubusercontent.com/X4BNet/lists_vpn/main/ipv4.txt"
    vpn_blocklist_refresh_hours: int = 24

    # Alerting
    siem_webhook_url: str = ""
    slack_alert_webhook: str = ""
    pagerduty_key: str = ""

    @property
    def is_production(self) -> bool:
        return self.app_env == "production"


@lru_cache
def get_settings() -> Settings:
    return Settings()
