"""ATO Fraud Detection — FastAPI gateway."""
from __future__ import annotations

import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

import structlog
import uvicorn
from fastapi import FastAPI, HTTPException, Request, status
from fastapi.middleware.cors import CORSMiddleware
from prometheus_client import Counter, Histogram, make_asgi_app

from services.config import get_settings
from services.features.extractor import FeatureExtractor
from services.models import Decision, LoginEvent, ScoringResult
from services.rules.engine import RulesEngine
from services.scorer.ml_scorer import MLScorer

log = structlog.get_logger()
settings = get_settings()

# ── Prometheus metrics ────────────────────────────────────────────────────────
REQUEST_COUNT = Counter("ato_requests_total", "Total scoring requests", ["decision"])
REQUEST_LATENCY = Histogram(
    "ato_request_latency_seconds",
    "End-to-end scoring latency",
    buckets=[0.001, 0.003, 0.005, 0.01, 0.025, 0.05, 0.1, 0.5],
)
SCORE_HIST = Histogram(
    "ato_risk_score", "Risk score distribution", buckets=list(range(0, 110, 10))
)


# ── Lifespan ──────────────────────────────────────────────────────────────────
@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    log.info("startup", env=settings.app_env)

    app.state.features = FeatureExtractor()
    app.state.rules = RulesEngine()
    app.state.scorer = MLScorer(model_path=settings.model_path)

    await app.state.features.startup()
    await app.state.scorer.startup()

    log.info("all_services_ready")
    yield

    await app.state.features.shutdown()
    log.info("shutdown_complete")


# ── App ───────────────────────────────────────────────────────────────────────
app = FastAPI(
    title="ATO Fraud Detection API",
    version="1.0.0",
    docs_url=None if settings.is_production else "/docs",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[] if settings.is_production else ["*"],
    allow_methods=["GET", "POST"],
    allow_headers=["*"],
)

app.mount("/metrics", make_asgi_app())


@app.middleware("http")
async def log_requests(request: Request, call_next):
    start = time.perf_counter()
    response = await call_next(request)
    ms = (time.perf_counter() - start) * 1000
    log.info("http", method=request.method, path=request.url.path,
             status=response.status_code, ms=round(ms, 2))
    return response


# ── Routes ────────────────────────────────────────────────────────────────────
@app.get("/health", tags=["ops"])
async def health():
    return {"status": "ok", "version": "1.0.0", "env": settings.app_env}


@app.get("/ready", tags=["ops"])
async def ready(request: Request):
    if not request.app.state.scorer.is_ready:
        raise HTTPException(503, "ML model not ready")
    return {"ready": True}


@app.get("/rules", tags=["admin"])
async def list_rules(request: Request):
    """List all registered rules (useful for admin UI)."""
    return {"rules": request.app.state.rules.list_rules()}


@app.post(
    "/score",
    response_model=ScoringResult,
    status_code=status.HTTP_200_OK,
    tags=["scoring"],
    summary="Score a login event for ATO risk",
    description=(
        "Synchronous scoring endpoint called by the auth service. "
        "Returns ALLOW / CHALLENGE / BLOCK with full audit trail. "
        "Target latency: <10ms p99."
    ),
)
async def score_login(event: LoginEvent, request: Request) -> ScoringResult:
    total_start = time.perf_counter()

    features_svc: FeatureExtractor = request.app.state.features
    rules_engine: RulesEngine = request.app.state.rules
    ml_scorer: MLScorer = request.app.state.scorer

    # 1. Feature extraction
    t0 = time.perf_counter()
    features = await features_svc.extract(event)
    latency_features_ms = (time.perf_counter() - t0) * 1000

    # 2. Rules engine
    t0 = time.perf_counter()
    rule_hits, rules_score = rules_engine.evaluate(features, event)
    latency_rules_ms = (time.perf_counter() - t0) * 1000

    # 3. ML scoring
    t0 = time.perf_counter()
    ml_result = await ml_scorer.score(features)
    latency_ml_ms = (time.perf_counter() - t0) * 1000

    # 4. Blend + decide
    final_score = _blend(rules_score, ml_result.score)
    decision = _decide(final_score)

    latency_total_ms = (time.perf_counter() - total_start) * 1000

    result = ScoringResult(
        event_id=event.event_id,
        user_id=event.user_id,
        timestamp=event.timestamp,
        decision=decision,
        final_score=final_score,
        ml_score=ml_result,
        rules_score=rules_score,
        rule_hits=rule_hits,
        latency_features_ms=round(latency_features_ms, 2),
        latency_rules_ms=round(latency_rules_ms, 2),
        latency_ml_ms=round(latency_ml_ms, 2),
        latency_total_ms=round(latency_total_ms, 2),
    )

    REQUEST_COUNT.labels(decision=decision.value).inc()
    REQUEST_LATENCY.observe(latency_total_ms / 1000)
    SCORE_HIST.observe(final_score)

    log.info(
        "scored",
        user_id=event.user_id,
        decision=decision.value,
        final_score=final_score,
        rule_hits=len(rule_hits),
        ms=round(latency_total_ms, 2),
    )

    return result


def _blend(rules_score: int, ml_score: int) -> int:
    """40% rules + 60% ML, capped at 100."""
    return min(int(rules_score * 0.40 + ml_score * 0.60), 100)


def _decide(score: int) -> Decision:
    block_threshold = int(settings.model_score_threshold_block * 100)
    challenge_threshold = int(settings.model_score_threshold_challenge * 100)
    if score >= block_threshold:
        return Decision.BLOCK
    if score >= challenge_threshold:
        return Decision.CHALLENGE
    return Decision.ALLOW


if __name__ == "__main__":
    uvicorn.run(
        "services.api.main:app",
        host=settings.api_host,
        port=settings.api_port,
        workers=settings.api_workers,
        log_level=settings.log_level.lower(),
    )
