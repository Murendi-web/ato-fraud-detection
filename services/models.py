"""Core domain models shared across all services."""
from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Annotated
from uuid import UUID, uuid4

from pydantic import BaseModel, Field


class Decision(str, Enum):
    ALLOW = "ALLOW"
    CHALLENGE = "CHALLENGE"
    BLOCK = "BLOCK"


class Severity(str, Enum):
    LOW = "low"
    MED = "med"
    HIGH = "high"


class LoginEvent(BaseModel):
    """Raw login event posted by the auth service."""
    event_id: UUID = Field(default_factory=uuid4)
    timestamp: datetime = Field(default_factory=datetime.utcnow)

    # Identity
    user_id: str
    session_id: str

    # Network
    ip_address: str
    user_agent: str

    # Credentials
    failed_attempts: Annotated[int, Field(ge=0, le=100)] = 0

    # Behavioral biometrics (optional — populated by JS agent in browser)
    typing_speed_cps: float | None = None   # chars per second on password field
    mouse_entropy: float | None = None       # 0.0 = perfectly straight, 1.0 = chaotic
    time_to_submit_ms: int | None = None     # ms from page load to form submit

    model_config = {
        "json_schema_extra": {
            "example": {
                "user_id": "usr_abc123",
                "session_id": "sess_xyz789",
                "ip_address": "203.0.113.42",
                "user_agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36",
                "failed_attempts": 0,
                "typing_speed_cps": 4.2,
                "mouse_entropy": 0.73,
                "time_to_submit_ms": 3400,
            }
        }
    }


class EnrichedFeatures(BaseModel):
    """Feature vector used by both rules engine and ML scorer."""

    # GeoIP
    country_code: str = "XX"
    region: str = ""
    is_high_risk_country: bool = False

    # IP reputation
    is_vpn: bool = False
    is_proxy: bool = False
    is_tor: bool = False
    ip_abuse_score: float = 0.0

    # Device
    device_fingerprint: str = ""
    is_new_device: bool = False

    # Login history (from Redis)
    is_new_ip: bool = False
    logins_last_1h: int = 0
    logins_last_24h: int = 0
    failed_last_1h: int = 0
    time_since_last_login_s: int = 0

    # Behavioral biometrics
    typing_speed_cps: float = 0.0
    mouse_entropy: float = 0.5
    time_to_submit_ms: int = 0


class RuleHit(BaseModel):
    rule_id: str
    severity: Severity
    score: int
    detail: str


class MLScore(BaseModel):
    probability: float
    score: int          # 0–100
    model_version: str
    feature_importance: dict[str, float] = Field(default_factory=dict)


class ScoringResult(BaseModel):
    """Full result returned to the auth service."""
    event_id: UUID
    user_id: str
    timestamp: datetime

    decision: Decision
    final_score: int
    ml_score: MLScore
    rules_score: int
    rule_hits: list[RuleHit]

    # Latency breakdown (ms)
    latency_features_ms: float = 0.0
    latency_rules_ms: float = 0.0
    latency_ml_ms: float = 0.0
    latency_total_ms: float = 0.0
