# Deployment Guide

## Local Development (Docker Compose)

```bash
# 1. Start all services
make docker-up

# 2. Check services are healthy
docker compose ps

# 3. Test the API
curl -X POST http://localhost:8000/score \
  -H "Content-Type: application/json" \
  -d @tests/fixtures/sample_normal.json

# 4. View dashboards
# Grafana: http://localhost:3001 (admin/admin)
# Prometheus: http://localhost:9090
# API docs: http://localhost:8000/docs
```

## Kubernetes (Production)

### Prerequisites

- kubectl configured
- Docker registry access (ECR, GCR, DockerHub, etc.)
- Helm (optional, for package management)

### Steps

1. **Build and push Docker image**
   ```bash
   docker build -f infrastructure/docker/Dockerfile.api -t myregistry/ato-api:v1.0.0 .
   docker push myregistry/ato-api:v1.0.0
   ```

2. **Update Kubernetes manifests**
   ```bash
   # Edit infrastructure/k8s/deployment.yaml
   # - Update image URL
   # - Update resource limits
   # - Configure health checks
   ```

3. **Deploy**
   ```bash
   kubectl apply -f infrastructure/k8s/namespace.yaml
   kubectl apply -f infrastructure/k8s/postgres-statefulset.yaml
   kubectl apply -f infrastructure/k8s/redis-statefulset.yaml
   kubectl apply -f infrastructure/k8s/deployment.yaml
   kubectl apply -f infrastructure/k8s/service.yaml
   ```

4. **Verify**
   ```bash
   kubectl get pods -n ato
   kubectl logs -n ato deployment/ato-api -f
   ```

### ConfigMap & Secrets

Store sensitive config in Kubernetes secrets:

```bash
kubectl create secret generic ato-secrets \
  --from-literal=POSTGRES_PASSWORD=<secure-password> \
  --from-literal=REDIS_PASSWORD=<secure-password> \
  -n ato
```

### Scaling

```bash
 
kubectl scale deployment ato-api --replicas=5 -n ato

kubectl apply -f infrastructure/k8s/hpa.yaml
```

## AWS ECS (Alternative to Kubernetes)

1. Create ECS cluster:
   ```bash
   aws ecs create-cluster --cluster-name ato-prod
   ```

2. Register task definition:
   ```bash
   aws ecs register-task-definition --cli-input-json file://infrastructure/ecs-task-definition.json
   ```

3. Create service:
   ```bash
   aws ecs create-service --cluster ato-prod --service-name ato-api \
     --task-definition ato-api:1 --desired-count 3
   ```

## CI/CD (GitHub Actions)

See `.github/workflows/` for automated:
- Testing on every push
- Building Docker images on releases
- Deploying to Kubernetes on tagged commits

## Monitoring & Alerts

### Prometheus metrics endpoints

- API metrics: `http://localhost:8000/metrics`
- Metric names:
  - `ato_requests_total{decision="ALLOW|CHALLENGE|BLOCK"}`
  - `ato_request_latency_seconds` (histogram, p99 <10ms)
  - `ato_risk_score` (histogram of risk scores)

### Grafana dashboards

Pre-built dashboards in `infrastructure/grafana/`:
- Real-time decision breakdown
- Latency P50/P95/P99 trends
- ML model accuracy drift
- False positive / false negative rate

### Alert rules

```yaml

- alert: ATOHighLatency
  expr: histogram_quantile(0.99, ato_request_latency_seconds) > 0.01
  for: 5m
  annotations:
    summary: "ATO API P99 latency > 10ms"
```

## Backup & Disaster Recovery

### PostgreSQL

```bash

docker compose exec postgres pg_dump -U ato ato_fraud > backup.sql


docker compose exec -T postgres psql -U ato ato_fraud < backup.sql
```

### Model versioning

Store trained models in S3 or GCS:
```bash
aws s3 cp ml/serving/models/ato_model.onnx s3://mybucket/models/ato_v1.0.0.onnx
```

## Performance Tuning

1. **Redis optimization**
   - Increase `maxmemory` if hitting evictions
   - Use pipeline for batch operations
   - Enable persistence (`appendonly yes`) for durability

2. **PostgreSQL tuning**
   ```sql
  
   ALTER SYSTEM SET shared_buffers = '4GB';
  
   ALTER SYSTEM SET checkpoint_timeout = '15min';
   ```

3. **API workers**
   - Start with `workers = CPU_count * 2 + 1`
   - Monitor with `ps aux | grep uvicorn`
   - Adjust based on latency metrics

4. **ML model inference**
   - Pre-warm the ONNX session at startup
   - Use thread pool (not asyncio) for CPU-bound tasks
   - Consider quantized models for faster inference

## Troubleshooting

| Issue | Solution |
|-------|----------|
| High latency | Check Redis/Postgres connectivity; profile with flame graphs |
| High false positive rate | Retrain model with recent data; adjust thresholds |
| Memory leak | Check for unbounded Redis keys; add TTL to all cached data |
| Kafka lag | Increase consumer parallelism; check downstream processing speed |

## Rollback procedure

```bash

kubectl rollout undo deployment/ato-api -n ato


kubectl patch service ato-api -n ato -p '{"spec":{"selector":{"version":"v1.0.0"}}}'
```
