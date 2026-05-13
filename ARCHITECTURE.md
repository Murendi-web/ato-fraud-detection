

## Components

### 1. Feature Extractor (`services/features/extractor.py`)

Enriches raw login events with contextual features.

**Inputs:**
- IP address → GeoIP country/region
- User-Agent + IP subnet → Device fingerprint
- Redis velocity counters (async concurrent lookups)

**Outputs:**
- `EnrichedFeatures` (15 features)

**Latency:** ~2–3ms
- GeoIP: <1ms (offline MaxMind DB)
- Redis gets: ~0.5–1ms each (pipelined)
- VPN check: ~0.1ms (in-memory set)

### 2. Rules Engine (`services/rules/engine.py`)

Declarative rule-based scoring. Rules are auto-registered via decorators.

**Rules (14 total):**
1. BRUTE_FORCE (5+ failed attempts) — HIGH (35 pts)
2. CREDENTIAL_STUFFING_VELOCITY (10+ logins/hr) — HIGH (35 pts)
3. VPN_DETECTED — MED (20 pts)
4. PROXY_DETECTED — MED (20 pts)
5. TOR_EXIT_NODE — HIGH (35 pts)
6. HIGH_IP_ABUSE_SCORE (>75) — HIGH (35 pts)
7. NEW_DEVICE_AND_IP — HIGH (35 pts)
8. NEW_DEVICE_ONLY — MED (20 pts)
9. HIGH_RISK_GEOGRAPHY — HIGH (35 pts)
10. BOT_TYPING_SPEED (>10 cps) — HIGH (35 pts)
11. LOW_MOUSE_ENTROPY (<0.1) — MED (20 pts)
12. INSTANT_FORM_SUBMIT (<500ms) — MED (20 pts)
13. IMPOSSIBLE_TRAVEL — HIGH (35 pts)
14. DORMANT_ACCOUNT_NEW_DEVICE — MED (20 pts)

**Scoring:** Sum of triggered rule scores, capped at 100.

**Latency:** ~0.1–0.2ms (stateless, CPU-only)

### 3. ML Scorer (`services/scorer/ml_scorer.py`)

ONNX runtime for fast inference. Model trained with LightGBM on labeled historical data.

**Features (15):**
- failed_attempts, is_vpn, is_proxy, is_tor, ip_abuse_score
- is_new_device, is_new_ip, is_high_risk_country
- logins_last_1h, logins_last_24h, failed_last_1h
- time_since_last_login_s
- typing_speed_cps, mouse_entropy, time_to_submit_ms

**Model:** Gradient Boosted Decision Trees
- Framework: LightGBM (500 estimators, depth=31, learning_rate=0.05)
- Class balance: scale_pos_weight = (legit / fraud ratio)
- Early stopping: if val loss doesn't improve for 50 rounds

**Output:** Probability [0, 1] → rescaled to 0–100

**Latency:** ~2–4ms p99 (ONNX CPU inference)

**Fallback:** If ONNX model unavailable, uses heuristic scoring (weighted rule sum)

### 4. Decision Engine

Blends rules (40%) + ML (60%) scores:
```
final_score = rules_score × 0.40 + ml_score × 0.60
```

**Thresholds (configurable via env vars):**
- `< 40` → ALLOW (login proceeds)
- `40–69` → CHALLENGE (require MFA / email OTP)
- `≥ 70` → BLOCK (reject + alert)

### 5. Data Stores

#### PostgreSQL (Historical)
- Login events (audit log)
- User profiles (last login time, account creation date)
- Fraud labels (for model training)

#### Redis (Real-time)
- Velocity counters (sliding windows)
- Device fingerprints (90-day TTL)
- VPN/proxy blocklist (cached, 24-hour TTL)

#### Kafka (Events)
- Incoming `auth.login.events` (from auth service)
- Outgoing `ato.decisions` (scoring results)

### 6. Monitoring

**Prometheus metrics:**
- `ato_requests_total{decision="ALLOW|CHALLENGE|BLOCK"}` — counter
- `ato_request_latency_seconds` — histogram (p50/p99)
- `ato_risk_score` — histogram of risk scores

**Grafana dashboards:**
- Real-time decision breakdown (pie chart)
- Latency trends (p99 over time)
- Model accuracy (precision/recall)
- FP/FN rate monitoring

## Data Flow

### Happy Path (Normal Login)

```
1. Auth service → POST /score (LoginEvent)
   user_id=usr_alice, ip=203.0.113.1, failed_attempts=0

2. API validates request, generates event_id

3. Feature Extractor (async parallel):
   - GeoIP: 203.0.113.1 → US, California
   - Device FP: SHA256(UA + /24) → "a1b2c3d4"
     → New? NO (seen before)
   - Redis velocity:
     - logins_1h: 1
     - is_new_ip: NO
   Result: EnrichedFeatures {country_code="US", is_new_device=False, ...}

4. Rules Engine: 0 rules triggered
   → rules_score = 0

5. ML Scorer: ONNX inference
   → prob_fraud = 0.08 → ml_score = 8

6. Decision: final = 0×0.4 + 8×0.6 = 4.8 ≈ 5
   → ALLOW

7. Return result (latency: ~6ms)

8. Auth service allows login
```

### Attack Scenario (High-Risk Login)

```
1. Auth service → POST /score (LoginEvent)
   user_id=usr_bob, ip=185.220.101.34, failed_attempts=8

2. Feature Extractor:
   - GeoIP: → RU, Moscow (is_high_risk_country=True)
   - Device FP: → New device
   - Redis velocity:
     - logins_1h: 15 (credential stuffing!)
     - failed_1h: 8
   Result: EnrichedFeatures {country_code="RU", is_new_device=True, logins_1h=15, ...}

3. Rules Engine:
   - BRUTE_FORCE: 8 failed attempts → +35
   - CREDENTIAL_STUFFING_VELOCITY: 15 logins/h → +35
   - VPN_DETECTED (IP in blocklist) → +20
   - NEW_DEVICE_AND_IP → +35
   - HIGH_RISK_GEOGRAPHY: RU → +35
   Total (capped): 100 pts
   → rules_score = 100

4. ML Scorer:
   → prob_fraud = 0.85 → ml_score = 85

5. Decision: final = 100×0.4 + 85×0.6 = 91
   → BLOCK

6. Return result + audit trail
   
7. Auth service:
   - Rejects login
   - Sends email to user
   - Logs to SIEM
   - Invalidates existing sessions
```

## Performance Characteristics

| Metric | Target | Typical | Notes |
|--------|--------|---------|-------|
| P50 latency | — | ~4ms | Features + rules + ML |
| P99 latency | <10ms | ~6ms | Includes network/GC jitter |
| Throughput | 5k RPS | 8k RPS | Per-instance on 4-core CPU |
| Feature extraction | — | 2–3ms | GeoIP + Redis pipelined |
| Rules engine | — | 0.1–0.2ms | Stateless, no I/O |
| ML inference | — | 2–4ms | ONNX CPU on single thread |
| Memory per instance | — | ~150MB | ONNX model + Redis conn pool |
| DB queries | 0 | 0 | Features read from cache |

## Scalability

**Vertical scaling:**
- Increase `API_WORKERS` (default 4)
- Deploy multiple GPU workers if using TensorFlow/PyTorch

**Horizontal scaling:**
- Run N API instances behind a load balancer
- Each instance connects to shared Redis + Postgres
- Kafka event stream auto-partitions across consumers

**Example: 50k RPS**
- 7 API instances × 8k RPS = 56k RPS
- Redis: use Redis Cluster or Sentinel for HA
- Postgres: replicate with read replicas for analytics

## Security Considerations

1. **Model security:** Stored in secure registry, cryptographically signed
2. **Data privacy:** No sensitive user data in logs/metrics
3. **Rate limiting:** Add per-user/IP rate limits to prevent gaming
4. **SIEM integration:** All BLOCK decisions logged for SOC review
5. **Model drift:** Weekly retraining pipeline with labeled feedback loop
6. **A/B testing:** Shadow mode to evaluate new model versions before rollout

## Failure Modes & Fallbacks

| Failure | Behavior |
|---------|----------|
| Redis unavailable | Rules still fire (no velocity); use ML score |
| GeoIP DB missing | Assume low-risk country; still score with other features |
| ML model missing | Use heuristic scoring (rules-only blend) |
| Kafka down | Queue decisions in memory; retry on reconnect |
| Postgres down | Still serve requests (no historical audit); fail gracefully |

**Principle:** System remains operational even if optional enrichment fails.
