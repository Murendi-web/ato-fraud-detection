"""
Feature Extraction Service.

Enriches a raw LoginEvent with:
  - GeoIP (country, region) via MaxMind GeoLite2
  - VPN / proxy / Tor detection via IP blocklist
  - Device novelty (is this fingerprint new for this user?)
  - Velocity counters from Redis sliding windows
  - Behavioral biometric normalization
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import time
from typing import Any

import redis.asyncio as aioredis
import structlog

from services.config import get_settings
from services.models import EnrichedFeatures, LoginEvent

log = structlog.get_logger()
settings = get_settings()

HIGH_RISK_COUNTRIES: frozenset[str] = frozenset(
    {"CN", "RU", "NG", "KP", "IR", "BY", "SY"}
)


class FeatureExtractor:
    def __init__(self) -> None:
        self._redis: aioredis.Redis | None = None
        self._vpn_set: set[str] = set()
        self._geo_reader: Any = None

    # ── Lifecycle ─────────────────────────────────────────────────────────────
    async def startup(self) -> None:
        self._redis = aioredis.from_url(
            f"redis://{settings.redis_host}:{settings.redis_port}",
            password=settings.redis_password or None,
            db=settings.redis_db,
            decode_responses=True,
            socket_timeout=0.5,
        )
        await self._load_vpn_list()
        self._load_geoip()
        log.info("feature_extractor_ready")

    async def shutdown(self) -> None:
        if self._redis:
            await self._redis.aclose()

    # ── Main entry ────────────────────────────────────────────────────────────
    async def extract(self, event: LoginEvent) -> EnrichedFeatures:
        geo_task = asyncio.create_task(self._geo_lookup(event.ip_address))
        velocity_task = asyncio.create_task(self._velocity(event))
        device_task = asyncio.create_task(self._device(event))
        ip_rep_task = asyncio.create_task(self._ip_reputation(event.ip_address))

        geo = await geo_task
        velocity = await velocity_task
        device = await device_task
        ip_rep = await ip_rep_task

        return EnrichedFeatures(
            country_code=geo["country"],
            region=geo["region"],
            is_high_risk_country=geo["country"] in HIGH_RISK_COUNTRIES,
            is_vpn=ip_rep["is_vpn"],
            is_proxy=ip_rep["is_proxy"],
            is_tor=ip_rep["is_tor"],
            ip_abuse_score=ip_rep["abuse_score"],
            device_fingerprint=device["fingerprint"],
            is_new_device=device["is_new"],
            is_new_ip=velocity["is_new_ip"],
            logins_last_1h=velocity["logins_1h"],
            logins_last_24h=velocity["logins_24h"],
            failed_last_1h=velocity["failed_1h"],
            time_since_last_login_s=velocity["time_since_last_s"],
            typing_speed_cps=event.typing_speed_cps or 0.0,
            mouse_entropy=event.mouse_entropy or 0.5,
            time_to_submit_ms=event.time_to_submit_ms or 0,
        )

    # ── GeoIP ─────────────────────────────────────────────────────────────────
    async def _geo_lookup(self, ip: str) -> dict[str, str]:
        if self._geo_reader is None:
            return {"country": "XX", "region": ""}
        try:
            response = self._geo_reader.city(ip)
            return {
                "country": response.country.iso_code or "XX",
                "region": response.subdivisions.most_specific.name or "",
            }
        except Exception:
            return {"country": "XX", "region": ""}

    # ── IP Reputation ─────────────────────────────────────────────────────────
    async def _ip_reputation(self, ip: str) -> dict[str, Any]:
        """
        Check VPN blocklist. In production, also call AbuseIPDB or
        IPQualityScore for proxy/Tor/abuse score enrichment.
        """
        return {
            "is_vpn": ip in self._vpn_set,
            "is_proxy": False,      # TODO: integrate AbuseIPDB
            "is_tor": False,        # TODO: integrate Tor exit node list
            "abuse_score": 0.0,
        }

    # ── Device fingerprinting ────────────────────────────────────────────────
    async def _device(self, event: LoginEvent) -> dict[str, Any]:
        """
        Derive a stable device fingerprint from User-Agent + IP /24 subnet.
        In production: replace with FingerprintJS or similar and pass the
        fp_id directly in the LoginEvent payload.
        """
        raw = f"{event.user_agent}|{event.ip_address.rsplit('.', 1)[0]}"
        fingerprint = hashlib.sha256(raw.encode()).hexdigest()[:16]

        key = f"device:{event.user_id}:{fingerprint}"
        is_new = not bool(await self._safe_get(key))
        if is_new:
            await self._safe_set(key, "1", ex=86400 * 90)  # remember for 90 days

        return {"fingerprint": fingerprint, "is_new": is_new}

    # ── Velocity (Redis sliding windows) ─────────────────────────────────────
    async def _velocity(self, event: LoginEvent) -> dict[str, Any]:
        """
        All velocity counters use Redis sorted sets keyed by user.
        Score = Unix timestamp; members = session IDs.
        Sliding window = ZCOUNT key (now - window) now.
        """
        now = int(time.time())
        uid = event.user_id
        pipe = self._redis.pipeline()

        login_key = f"vel:{uid}:logins"
        failed_key = f"vel:{uid}:failed"
        ip_key = f"vel:{uid}:ips"
        last_key = f"vel:{uid}:last_ts"

        # Record this event
        pipe.zadd(login_key, {event.session_id: now})
        pipe.expire(login_key, 86400)

        if event.failed_attempts > 0:
            pipe.zadd(failed_key, {f"{event.session_id}:{now}": now})
            pipe.expire(failed_key, 3600)

        pipe.zadd(ip_key, {event.ip_address: now})
        pipe.expire(ip_key, 86400)

        # Counts
        pipe.zcount(login_key, now - 3600, now)      # [−6]
        pipe.zcount(login_key, now - 86400, now)     # [−5]
        pipe.zcount(failed_key, now - 3600, now)     # [−4]
        pipe.zrange(ip_key, 0, -1)                   # [−3] all recent IPs
        pipe.get(last_key)                            # [−2]
        pipe.set(last_key, str(now), ex=86400 * 30)  # [−1]

        results = await pipe.execute()

        logins_1h = int(results[-6]) - 1   # subtract the event we just added
        logins_24h = int(results[-5]) - 1
        failed_1h = int(results[-4])
        known_ips: list[str] = results[-3] or []
        last_ts: str | None = results[-2]

        return {
            "logins_1h": max(logins_1h, 0),
            "logins_24h": max(logins_24h, 0),
            "failed_1h": failed_1h,
            "is_new_ip": event.ip_address not in known_ips,
            "time_since_last_s": now - int(last_ts) if last_ts else 0,
        }

    # ── Redis helpers ─────────────────────────────────────────────────────────
    async def _safe_get(self, key: str) -> str | None:
        try:
            return await self._redis.get(key)
        except Exception as e:
            log.warning("redis_get_error", key=key, error=str(e))
            return None

    async def _safe_set(self, key: str, value: str, **kwargs: Any) -> None:
        try:
            await self._redis.set(key, value, **kwargs)
        except Exception as e:
            log.warning("redis_set_error", key=key, error=str(e))

    # ── Loaders ───────────────────────────────────────────────────────────────
    async def _load_vpn_list(self) -> None:
        cache_key = "meta:vpn_blocklist"
        try:
            cached = await self._redis.get(cache_key)
            if cached:
                self._vpn_set = set(json.loads(cached))
                log.info("vpn_list_from_cache", count=len(self._vpn_set))
                return

            import httpx
            async with httpx.AsyncClient(timeout=15) as client:
                resp = await client.get(settings.vpn_blocklist_url)
                ips = [
                    line.strip()
                    for line in resp.text.splitlines()
                    if line.strip() and not line.startswith("#")
                ]
                self._vpn_set = set(ips)
                await self._redis.set(
                    cache_key, json.dumps(ips),
                    ex=settings.vpn_blocklist_refresh_hours * 3600,
                )
                log.info("vpn_list_loaded", count=len(ips))
        except Exception as e:
            log.warning("vpn_list_load_failed", error=str(e))
            self._vpn_set = set()

    def _load_geoip(self) -> None:
        try:
            import geoip2.database
            self._geo_reader = geoip2.database.Reader(settings.maxmind_db_path)
            log.info("geoip_loaded")
        except Exception as e:
            log.warning("geoip_not_available", error=str(e))
            self._geo_reader = None
