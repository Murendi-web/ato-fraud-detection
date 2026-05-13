"""Tests for the rules engine."""
import pytest

from services.models import Decision, EnrichedFeatures, LoginEvent, Severity
from services.rules.engine import RulesEngine


@pytest.fixture
def engine():
    return RulesEngine()


@pytest.fixture
def normal_features():
    return EnrichedFeatures(
        country_code="US",
        is_high_risk_country=False,
        is_vpn=False,
        is_new_device=False,
        is_new_ip=False,
        logins_last_1h=1,
        failed_last_1h=0,
        typing_speed_cps=3.5,
        mouse_entropy=0.8,
    )


@pytest.fixture
def attack_features():
    return EnrichedFeatures(
        country_code="RU",
        is_high_risk_country=True,
        is_vpn=True,
        is_proxy=True,
        is_new_device=True,
        is_new_ip=True,
        logins_last_1h=15,
        failed_last_1h=8,
        typing_speed_cps=12.5,
        mouse_entropy=0.02,
        time_to_submit_ms=300,
    )


def test_normal_login_no_rules_triggered(engine, normal_features):
    """Normal login should trigger no rules."""
    hits, score = engine.evaluate(normal_features)
    assert len(hits) == 0
    assert score == 0


def test_brute_force_rule(engine):
    features = EnrichedFeatures(failed_last_1h=5)
    event = LoginEvent(
        user_id="test", session_id="test",
        ip_address="127.0.0.1", user_agent="test",
        failed_attempts=5,
    )
    hits, _ = engine.evaluate(features, event)
    assert any(h.rule_id == "BRUTE_FORCE" for h in hits)


def test_high_risk_geography(engine):
    features = EnrichedFeatures(
        country_code="CN",
        is_high_risk_country=True,
    )
    hits, _ = engine.evaluate(features)
    assert any(h.rule_id == "HIGH_RISK_GEOGRAPHY" for h in hits)


def test_new_device_and_ip(engine):
    features = EnrichedFeatures(
        is_new_device=True,
        is_new_ip=True,
    )
    hits, _ = engine.evaluate(features)
    assert any(h.rule_id == "NEW_DEVICE_AND_IP" for h in hits)
    hit = next(h for h in hits if h.rule_id == "NEW_DEVICE_AND_IP")
    assert hit.severity == Severity.HIGH


def test_bot_typing_speed(engine):
    features = EnrichedFeatures(typing_speed_cps=15.0)
    hits, _ = engine.evaluate(features)
    assert any(h.rule_id == "BOT_TYPING_SPEED" for h in hits)


def test_multiple_rules(engine, attack_features):
    """Attack scenario should trigger multiple rules."""
    hits, score = engine.evaluate(attack_features)
    assert len(hits) > 3
    assert score > 50


def test_score_capped_at_100(engine):
    """Even with many rules, score should not exceed 100."""
    features = EnrichedFeatures(
        is_vpn=True,
        is_proxy=True,
        is_tor=True,
        is_new_device=True,
        is_new_ip=True,
        is_high_risk_country=True,
        failed_last_1h=10,
        typing_speed_cps=15.0,
        mouse_entropy=0.01,
    )
    _, score = engine.evaluate(features)
    assert score <= 100


def test_list_rules(engine):
    """Should be able to introspect all rules."""
    rules = engine.list_rules()
    assert len(rules) > 10
    assert all("rule_id" in r and "severity" in r for r in rules)
    assert any(r["rule_id"] == "BRUTE_FORCE" for r in rules)
