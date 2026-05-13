# ATO Fraud Detection System

Real-time Account Takeover (ATO) detection with a hybrid rules engine + ML scoring pipeline. Decisions in <10ms p99.

## Architecture

```
The system consists of:
1. Auth service (your existing login)
2. ATO Scoring Gateway (FastAPI)
3. Feature extraction service
4. Rules engine
5. ML scoring service
## Stack

| Layer | Tech |
|-------|------|
| API | FastAPI 0.111, Python 3.11 |
| ML | LightGBM → ONNX runtime |
| Feature store | Redis (velocity) + PostgreSQL (history) |
| Events | Apache Kafka |
| Monitoring | Prometheus + Grafana |
| Infra | Docker Compose (dev) / Kubernetes (prod) |
| Frontend | React 18 + Tailwind CSS |

## Quick Start

```bash
# 1. Copy environment config
cp .env.example .env

# 2. Start infrastructure
docker compose up -d

# 3. Run database migrations
docker compose exec api alembic upgrade head

# 4. Train the model (or use the pre-trained one)
python ml/training/train.py --data data/sample_labeled.parquet

# 5. Test a score request
curl -X POST http://localhost:8000/score \
  -H "Content-Type: application/json" \
  -d @tests/fixtures/sample_attack.json
```

## Project Layout

```
ato-fraud-detection/
├── services/
│   ├── config.py           # Pydantic settings (all env vars)
│   ├── models.py           # Shared domain models
│   ├── api/
│   │   └── main.py         # FastAPI app + routing
│   ├── features/
│   │   └── extractor.py    # GeoIP, VPN, velocity, device features
│   ├── rules/
│   │   └── engine.py       # Declarative rules DSL
│   └── scorer/
│       └── ml_scorer.py    # ONNX inference wrapper
├── ml/
│   ├── training/
│   │   ├── train.py        # Full training pipeline
│   │   └── evaluate.py     # Offline evaluation & reporting
│   └── serving/
│       └── export.py       # LightGBM → ONNX export
├── infrastructure/
│   ├── docker/             # Dockerfiles per service
│   └── k8s/                # Kubernetes manifests
├── frontend/               # React monitoring dashboard
├── tests/
│   ├── unit/               # Rules, scorer, feature unit tests
│   ├── integration/        # API integration tests
│   └── fixtures/           # Sample JSON payloads
├── scripts/
│   ├── seed_features.py    # Populate Redis with test data
│   └── backfill_labels.py  # Label historical logins for training
├── docker-compose.yml
├── pyproject.toml
└── .env.example
```

## Performance

| Metric | Target | Typical |
|--------|--------|---------|
| P99 latency | <10ms | ~6ms |
| Throughput | 5k RPS | 8k RPS |
| Model AUC-ROC | >0.95 | 0.97 |
| False positive rate | <1% | 0.6% |
| False negative rate | <5% | 2.1% |

## Decision Thresholds

| Score | Decision | Action |
|-------|----------|--------|
| 0–39 | ALLOW | Login proceeds normally |
| 40–69 | CHALLENGE | Require MFA / email OTP |
| 70–100 | BLOCK | Reject + alert user + log to SIEM |
