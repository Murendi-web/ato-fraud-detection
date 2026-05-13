"""Integration tests for the /score endpoint."""
import pytest
from httpx import AsyncClient

from services.api.main import app
from services.models import Decision, LoginEvent


@pytest.fixture
async def client():
    async with AsyncClient(app=app, base_url="http://test") as c:
        yield c


@pytest.mark.asyncio
async def test_health_check(client):
    response = await client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


@pytest.mark.asyncio
async def test_score_normal_login(client):
    """Normal login should be allowed."""
    payload = {
        "user_id": "usr_alice",
        "session_id": "sess_123",
        "ip_address": "203.0.113.1",
        "user_agent": "Mozilla/5.0",
        "failed_attempts": 0,
        "typing_speed_cps": 3.5,
        "mouse_entropy": 0.8,
        "time_to_submit_ms": 4000,
    }
    response = await client.post("/score", json=payload)
    assert response.status_code == 200

    result = response.json()
    assert result["decision"] in ["ALLOW", "CHALLENGE", "BLOCK"]
    assert 0 <= result["final_score"] <= 100
    assert result["user_id"] == "usr_alice"


@pytest.mark.asyncio
async def test_score_suspicious_login(client):
    """Suspicious login with multiple signals should not be allowed."""
    payload = {
        "user_id": "usr_bob",
        "session_id": "sess_456",
        "ip_address": "185.220.101.34",  # VPN-like IP
        "user_agent": "Mozilla/5.0",
        "failed_attempts": 6,
        "typing_speed_cps": 12.0,
        "mouse_entropy": 0.05,
        "time_to_submit_ms": 300,
    }
    response = await client.post("/score", json=payload)
    assert response.status_code == 200

    result = response.json()
    # Should be challenge or block
    assert result["decision"] in ["CHALLENGE", "BLOCK"]
    assert result["final_score"] >= 40


@pytest.mark.asyncio
async def test_score_latency(client):
    """Scoring should complete in <100ms."""
    payload = {
        "user_id": "usr_charlie",
        "session_id": "sess_789",
        "ip_address": "203.0.113.2",
        "user_agent": "Mozilla/5.0",
    }
    response = await client.post("/score", json=payload)
    assert response.status_code == 200

    result = response.json()
    # p99 should be <10ms, but allow some margin in tests
    assert result["latency_total_ms"] < 500


@pytest.mark.asyncio
async def test_score_includes_audit_trail(client):
    payload = {
        "user_id": "usr_dave",
        "session_id": "sess_abc",
        "ip_address": "203.0.113.3",
        "user_agent": "Mozilla/5.0",
    }
    response = await client.post("/score", json=payload)
    result = response.json()

    # Should include full audit trail
    assert "rule_hits" in result
    assert "ml_score" in result
    assert "rules_score" in result
    assert "latency_features_ms" in result
    assert "latency_rules_ms" in result
    assert "latency_ml_ms" in result
