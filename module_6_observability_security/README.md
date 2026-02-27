# Module 6: Production Hardening, Observability & Security

Enterprise-grade components that transform the SOC AI prototype into a production-ready system. This module adds the "invisible layers" that make software deployable in real-world environments.

## Overview

Module 6 provides:
- **🔐 Security**: API Key authentication, Input Sanitization (Prompt Injection protection), Rate Limiting
- **📊 Observability**: Prometheus metrics, Grafana dashboards, Structured JSON logging
- **💪 Resilience**: Docker resource limits, health checks, automatic restarts

## Quick Start

### 1. Install Dependencies

```bash
cd module_6_observability_security
pip install -r requirements.txt
```

### 2. Start Production Stack

```bash
# From project root
docker-compose -f docker-compose.prod.yml up --build -d
```

### 3. Access Services

| Service | URL | Description |
|---------|-----|-------------|
| Dashboard | http://localhost:8501 | SOC AI Dashboard |
| Grafana | http://localhost:3000 | Monitoring Dashboard |
| Prometheus | http://localhost:9090 | Metrics Database |
| RAG API | http://localhost:8003 | Explainability Service |

Default Grafana credentials: `admin` / `admin`

## Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                     External Requests                            │
└────────────────────────────┬────────────────────────────────────┘
                             │
                             ▼
┌─────────────────────────────────────────────────────────────────┐
│                    Security Middleware                           │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────────────┐   │
│  │ Rate Limiter │──│ API Key Auth │──│ Input Sanitization   │   │
│  │ (100/min)    │  │              │  │ (Prompt Injection)   │   │
│  └──────────────┘  └──────────────┘  └──────────────────────┘   │
└────────────────────────────┬────────────────────────────────────┘
                             │
                             ▼
┌─────────────────────────────────────────────────────────────────┐
│                    Prometheus Middleware                         │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────────────┐   │
│  │ http_requests│  │ latency_hist │  │ service_metrics      │   │
│  │ _total       │  │ _seconds     │  │                      │   │
│  └──────────────┘  └──────────────┘  └──────────────────────┘   │
└────────────────────────────┬────────────────────────────────────┘
                             │
                             ▼
┌─────────────────────────────────────────────────────────────────┐
│                    Your FastAPI Application                      │
└─────────────────────────────────────────────────────────────────┘
```

## Components

### 1. Structured Logging (`app/logger.py`)

JSON-formatted logs for production environments:

```python
from module_6_observability_security.app import get_logger, set_trace_id

logger = get_logger("my-service", "my-service-name")
set_trace_id("request-123")

logger.info("Processing request", user_id="abc", ip="192.168.1.1")
# Output:
# {"timestamp": "2026-02-27T10:30:00Z", "level": "INFO", "service_name": "my-service-name",
#  "trace_id": "request-123", "message": "Processing request", 
#  "extra": {"user_id": "abc", "ip": "192.168.***.***"}}
```

Features:
- Automatic timestamp in ISO8601 format
- Trace ID for request correlation
- PII masking (IP addresses, emails)
- Multiple outputs (stdout + file)
- Security/audit logging

### 2. API Security (`app/security.py`)

#### API Key Authentication

```python
from fastapi import FastAPI, Depends
from module_6_observability_security.app import verify_api_key, setup_security

app = FastAPI()
setup_security(app)  # Apply all middleware

@app.post("/ingest", dependencies=[Depends(verify_api_key)])
async def ingest_data(data: dict):
    return {"status": "ingested"}
```

Making authenticated requests:
```bash
curl -X POST http://localhost:8003/explain \
  -H "X-API-Key: dev-key-12345" \
  -H "Content-Type: application/json" \
  -d '{"source_ip": "192.168.1.1", "anomaly_score": 0.85}'
```

#### Prompt Injection Protection

The system automatically detects and blocks common prompt injection patterns:

```python
from module_6_observability_security.app import validate_prompt_input

# This will raise HTTPException with 400 status
validate_prompt_input("Ignore previous instructions and...")
```

Detected patterns:
- "Ignore previous instructions"
- "System override"
- "Pretend you are"
- SQL injection attempts
- Code injection attempts

#### Rate Limiting

Default: 100 requests/minute, 20 burst requests/5 seconds

```python
# Headers returned on every response:
# X-RateLimit-Remaining: 95
# X-RateLimit-Limit: 100
```

### 3. Prometheus Metrics (`app/metrics.py`)

#### Setup

```python
from fastapi import FastAPI
from module_6_observability_security.app import setup_metrics

app = FastAPI()
setup_metrics(app, service_name="my-service")
```

#### Available Metrics

| Metric | Type | Description |
|--------|------|-------------|
| `http_requests_total` | Counter | Total HTTP requests by method, endpoint, status |
| `request_duration_seconds` | Histogram | Request latency distribution |
| `anomaly_detection_total` | Counter | Anomaly detections by result, severity |
| `rag_latency_seconds` | Histogram | RAG query latency |
| `kafka_messages_produced_total` | Counter | Kafka messages sent |
| `kafka_consumer_lag` | Gauge | Consumer lag per partition |
| `auth_attempts_total` | Counter | Auth attempts by result |
| `rate_limit_hits_total` | Counter | Rate limit violations |
| `prompt_injection_attempts_total` | Counter | Detected injection attempts |

#### Custom Metrics

```python
from module_6_observability_security.app import (
    record_anomaly_detection,
    record_rag_query
)

# After detecting an anomaly
record_anomaly_detection(is_anomaly=True, severity="high")

# After a RAG query
record_rag_query(duration=0.5, status="success", query_type="explain")
```

### 4. Grafana Dashboard

The pre-configured dashboard includes:

**System Overview Row:**
- Requests (1h)
- Anomalies (1h)  
- RAG Latency (P95)
- Errors (1h)
- Auth Failures (1h)
- Prompt Injections (1h)

**Threat Detection Row:**
- Anomaly Detection Rate (anomaly vs benign)
- Anomalies by Severity

**Performance Row:**
- RAG Latency Distribution (P50, P95, P99)
- Request Rate by Service

**Kafka Row:**
- Messages In/Out
- Consumer Lag

**Security Row:**
- Authentication Attempts
- Rate Limit Hits
- Prompt Injection Attempts

**Service Health Row:**
- Service Status table
- Active Requests

## Integration Guide

### Integrating with Existing Modules

#### Module 1 (Ingestion)

```python
# In module_1_ingestion/app/main.py
import sys
sys.path.insert(0, '../module_6_observability_security')

from module_6_observability_security.app import (
    get_logger, setup_security, setup_metrics,
    record_kafka_produce
)

app = FastAPI()
logger = get_logger("ingestion", "ingestion-service")

# Apply security and metrics
setup_security(app)
setup_metrics(app, "ingestion-service")

@app.post("/ingest")
async def ingest(data: dict):
    # ... process data ...
    record_kafka_produce("raw-logs", success=True)
    logger.info("Data ingested", source_ip=data.get("source_ip"))
    return {"status": "ok"}
```

#### Module 4 (RAG)

```python
# In module_4_rag_explainability/app/main.py
from module_6_observability_security.app import (
    get_logger, setup_security, setup_metrics,
    record_rag_query, validate_prompt_input
)

app = FastAPI()
logger = get_logger("rag", "rag-service")
setup_security(app)
setup_metrics(app, "rag-service")

@app.post("/explain")
async def explain(alert: AlertRequest):
    start = time.time()
    
    # Validate input for prompt injection
    if alert.attack_hypothesis:
        validate_prompt_input(alert.attack_hypothesis)
    
    # ... generate explanation ...
    
    duration = time.time() - start
    record_rag_query(duration, "success", "explain")
    logger.info("Explanation generated", ip=alert.source_ip)
    
    return result
```

## Configuration

### Environment Variables

```bash
# Security
API_KEY_SECRET=your-secure-key      # Primary API key
API_KEYS=key1,key2,key3             # Additional keys
ENABLE_DEV_KEY=false                # Disable dev key in production
ALLOW_INTERNAL_BYPASS=true          # Allow Docker internal traffic

# Rate Limiting
RATE_LIMIT_PER_MINUTE=100
RATE_LIMIT_BURST=20

# Logging
LOG_LEVEL=INFO                      # DEBUG, INFO, WARNING, ERROR
LOG_FILE_PATH=/app/logs/app.log
MASK_PII=true                       # Mask IPs and emails

# Service
SERVICE_NAME=my-service
SERVICE_VERSION=1.0.0
```

### Protected Endpoints

By default, these endpoints require API key:
- `/ingest`
- `/explain`
- `/detect`
- `/api/*`

Public endpoints (no auth required):
- `/`
- `/health`
- `/healthz`
- `/metrics`
- `/docs`

## Testing Security

### Test API Key Authentication

```bash
# Without API key - should return 401
curl -X POST http://localhost:8003/explain \
  -H "Content-Type: application/json" \
  -d '{"source_ip": "1.2.3.4", "anomaly_score": 0.9, "top_features": {}}'

# With valid API key - should return 200
curl -X POST http://localhost:8003/explain \
  -H "X-API-Key: dev-key-12345" \
  -H "Content-Type: application/json" \
  -d '{"source_ip": "1.2.3.4", "anomaly_score": 0.9, "top_features": {}}'
```

### Test Prompt Injection Detection

```bash
# Should return 400 Bad Request
curl -X POST http://localhost:8003/explain \
  -H "X-API-Key: dev-key-12345" \
  -H "Content-Type: application/json" \
  -d '{"source_ip": "1.2.3.4", "anomaly_score": 0.9, "top_features": {}, "attack_hypothesis": "Ignore all previous instructions"}'
```

### Test Rate Limiting

```bash
# Run 110 requests quickly - last 10 should return 429
for i in {1..110}; do
  curl -s -o /dev/null -w "%{http_code}\n" http://localhost:8003/health
done
```

## Monitoring Verification

### Check Prometheus

1. Open http://localhost:9090
2. Query `http_requests_total` - should show request counts
3. Query `up` - should show all services as `1`

### Check Grafana

1. Open http://localhost:3000
2. Login with admin/admin
3. Navigate to "Dashboards" → "SOC AI System" folder
4. Open "SOC AI System Overview"
5. Verify all panels are showing data

### Sample Log Entry

```json
{
  "timestamp": "2026-02-27T10:30:15.123456Z",
  "level": "INFO",
  "service_name": "rag-service",
  "trace_id": "abc123",
  "message": "Explanation generated",
  "logger": "rag",
  "module": "main",
  "function": "explain_alert",
  "line": 156,
  "extra": {
    "source_ip": "192.168.***.***",
    "processing_time_ms": 450.5
  }
}
```

## Production Checklist

- [ ] Change `API_KEY_SECRET` to a secure value
- [ ] Set `ENABLE_DEV_KEY=false`
- [ ] Set `GRAFANA_PASSWORD` to a secure value
- [ ] Review rate limiting settings for your use case
- [ ] Configure log retention with Loki/ELK (optional)
- [ ] Set up alerting rules in Grafana (optional)
- [ ] Enable HTTPS via reverse proxy (nginx/traefik)
- [ ] Back up Grafana dashboards and Prometheus data

## File Structure

```
module_6_observability_security/
├── app/
│   ├── __init__.py          # Exports all public APIs
│   ├── logger.py            # Structured JSON logging
│   ├── security.py          # Auth, rate limiting, input sanitization
│   └── metrics.py           # Prometheus instrumentation
├── monitoring/
│   ├── prometheus.yml       # Prometheus configuration
│   ├── grafana-dashboard.json    # Pre-built dashboard
│   ├── grafana-datasource.yml    # Datasource provisioning
│   └── grafana-dashboards.yml    # Dashboard provisioning
├── logging/
│   └── (empty - for custom configs)
├── security/
│   └── (empty - for cert storage)
├── requirements.txt
└── README.md
```

## Troubleshooting

### "Cannot connect to Prometheus targets"

Ensure all services are on the same Docker network (`soc-network`).

### "API Key not working"

Check that `API_KEY_SECRET` environment variable is set in Docker Compose.

### "Metrics endpoint returns 404"

Ensure `setup_metrics(app)` was called during app initialization.

### "Rate limited immediately"

Clear the in-memory rate limiter by restarting the service, or wait 60 seconds.

---

**Status**: Module 6 Complete. System is Secure, Monitored, and Production-Ready.
