"""
Rules Engine for ATO detection.

Rules are plain Python functions decorated with @rule().
Adding a new rule: decorate a function → it auto-registers.
The engine is stateless, synchronous, and runs in ~0.2ms.
"""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import TypeAlias

from services.models import EnrichedFeatures, LoginEvent, RuleHit, Severity

SEV_SCORES: dict[Severity, int] = {
    Severity.LOW: 10,
    Severity.MED: 20,
    Severity.HIGH: 35,
}

RuleFn: TypeAlias = Callable[[EnrichedFeatures, LoginEvent], str | None]


@dataclass
class _Entry:
    rule_id: str
    severity: Severity
    fn: RuleFn


_REGISTRY: list[_Entry] = []


def rule(rule_id: str, severity: Severity) -> Callable[[RuleFn], RuleFn]:
    def decorator(fn: RuleFn) -> RuleFn:
        _REGISTRY.append(_Entry(rule_id=rule_id, severity=severity, fn=fn))
        return fn
    return decorator


# ─────────────────────────────────────────────────────────────────────────────
# Rules
# ─────────────────────────────────────────────────────────────────────────────

@rule("BRUTE_FORCE", Severity.HIGH)
def _(f: EnrichedFeatures, e: LoginEvent) -> str | None:
    """5+ failed attempts on the account in the current session."""
    if e.failed_attempts >= 5:
        return f"{e.failed_attempts} consecutive failed login attempts"
    return None


@rule("CREDENTIAL_STUFFING_VELOCITY", Severity.HIGH)
def _(f: EnrichedFeatures, e: LoginEvent) -> str | None:
    """Abnormally high login attempts across sessions in the last hour."""
    if f.logins_last_1h > 10:
        return f"{f.logins_last_1h} login attempts in the last hour (threshold: 10)"
    return None


@rule("VPN_DETECTED", Severity.MED)
def _(f: EnrichedFeatures, e: LoginEvent) -> str | None:
    if f.is_vpn:
        return "Login via known VPN IP address"
    return None


@rule("PROXY_DETECTED", Severity.MED)
def _(f: EnrichedFeatures, e: LoginEvent) -> str | None:
    if f.is_proxy:
        return "Login via known open proxy"
    return None


@rule("TOR_EXIT_NODE", Severity.HIGH)
def _(f: EnrichedFeatures, e: LoginEvent) -> str | None:
    if f.is_tor:
        return "Login via Tor exit node"
    return None


@rule("HIGH_IP_ABUSE_SCORE", Severity.HIGH)
def _(f: EnrichedFeatures, e: LoginEvent) -> str | None:
    if f.ip_abuse_score >= 75:
        return f"IP abuse confidence score: {f.ip_abuse_score:.0f}/100"
    return None


@rule("NEW_DEVICE_AND_IP", Severity.HIGH)
def _(f: EnrichedFeatures, e: LoginEvent) -> str | None:
    """Both device AND IP are new — strong ATO indicator."""
    if f.is_new_device and f.is_new_ip:
        return "Both device fingerprint and IP address are new for this user"
    return None


@rule("NEW_DEVICE_ONLY", Severity.MED)
def _(f: EnrichedFeatures, e: LoginEvent) -> str | None:
    if f.is_new_device and not f.is_new_ip:
        return "Device fingerprint not previously seen for this user"
    return None


@rule("HIGH_RISK_GEOGRAPHY", Severity.HIGH)
def _(f: EnrichedFeatures, e: LoginEvent) -> str | None:
    if f.is_high_risk_country:
        return f"Login from high-risk country: {f.country_code}"
    return None


@rule("BOT_TYPING_SPEED", Severity.HIGH)
def _(f: EnrichedFeatures, e: LoginEvent) -> str | None:
    """
    Humans type passwords at 2–6 chars/sec.
    >10 chars/sec is physically impossible and indicates automation.
    """
    if f.typing_speed_cps > 10.0:
        return f"Typing speed {f.typing_speed_cps:.1f} chars/sec (bot threshold: >10)"
    return None


@rule("LOW_MOUSE_ENTROPY", Severity.MED)
def _(f: EnrichedFeatures, e: LoginEvent) -> str | None:
    """Bots produce unnaturally straight mouse paths."""
    if 0.0 < f.mouse_entropy < 0.10:
        return f"Mouse path entropy {f.mouse_entropy:.3f} (bot threshold: <0.10)"
    return None


@rule("INSTANT_FORM_SUBMIT", Severity.MED)
def _(f: EnrichedFeatures, e: LoginEvent) -> str | None:
    """Form submitted in <500ms — impossible for human typing."""
    if 0 < f.time_to_submit_ms < 500:
        return f"Form submitted in {f.time_to_submit_ms}ms (human minimum: ~500ms)"
    return None


@rule("IMPOSSIBLE_TRAVEL", Severity.HIGH)
def _(f: EnrichedFeatures, e: LoginEvent) -> str | None:
    """
    IP changed within 1 hour of last login.
    Full impossible-travel: compare geo coordinates + km/h between sessions.
    """
    if f.is_new_ip and 0 < f.time_since_last_login_s < 3600:
        mins = f.time_since_last_login_s // 60
        return f"IP changed {mins} minutes after previous login (possible impossible travel)"
    return None


@rule("DORMANT_ACCOUNT_NEW_DEVICE", Severity.MED)
def _(f: EnrichedFeatures, e: LoginEvent) -> str | None:
    """Account dormant 90+ days, now accessed from new device."""
    days = f.time_since_last_login_s / 86400
    if days > 90 and f.is_new_device:
        return f"Account inactive {days:.0f} days; now accessed from unseen device"
    return None


# ─────────────────────────────────────────────────────────────────────────────
# Engine
# ─────────────────────────────────────────────────────────────────────────────

class RulesEngine:
    """Stateless, thread-safe rules evaluator."""

    def evaluate(
        self,
        features: EnrichedFeatures,
        event: LoginEvent | None = None,
    ) -> tuple[list[RuleHit], int]:
        """
        Run all registered rules against the enriched feature set.

        Returns:
            hits:        list of triggered RuleHit objects
            total_score: sum of triggered rule scores, capped at 100
        """
        if event is None:
            event = LoginEvent(
                user_id="__stub__", session_id="__stub__",
                ip_address="127.0.0.1", user_agent="stub",
            )

        hits: list[RuleHit] = []
        for entry in _REGISTRY:
            detail = entry.fn(features, event)
            if detail:
                hits.append(RuleHit(
                    rule_id=entry.rule_id,
                    severity=entry.severity,
                    score=SEV_SCORES[entry.severity],
                    detail=detail,
                ))

        total_score = min(sum(h.score for h in hits), 100)
        return hits, total_score

    @staticmethod
    def list_rules() -> list[dict]:
        return [
            {"rule_id": e.rule_id, "severity": e.severity.value}
            for e in _REGISTRY
        ]
