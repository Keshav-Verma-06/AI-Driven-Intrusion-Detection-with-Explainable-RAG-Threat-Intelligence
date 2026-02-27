# SOC AI: Intelligent Intrusion Detection System

An enterprise-grade AI-powered Security Operations Center (SOC) that combines machine learning anomaly detection with RAG-based threat intelligence for real-time network security monitoring.

## System Architecture

```
                                    ┌──────────────────────────────────────────────────────┐
                                    │                   Module 5: Dashboard                 │
                                    │                  (localhost:8501)                     │
                                    │    ┌─────────────────────────────────────────────┐   │
                                    │    │  🔴 Anomaly Alerts   📊 Metrics   📝 RAG    │   │
                                    │    └─────────────────────────────────────────────┘   │
                                    └───────────────────────────┬──────────────────────────┘
                                                                │
                    ┌───────────────────────────────────────────┴───────────────────────────────────────────┐
                    │                                                                                        │
    ┌───────────────▼───────────────┐        ┌────────────────────────────────┐        ┌───────────────────────────────┐
    │   Module 3: Anomaly Detection │        │   Module 4: RAG Explainability │        │    Module 6: Observability    │
    │   (Autoencoder Model)         │        │   (localhost:8003)             │        │   (Prometheus + Grafana)      │
    │                               │        │                                │        │   localhost:9090, 3000        │
    │   - TensorFlow Autoencoder    │        │   - Knowledge Base             │        │   - Metrics Collection        │
    │   - Reconstruction Error      │        │   - MITRE ATT&CK               │        │   - Security Monitoring       │
    │   - Threshold Detection       │        │   - Threat Intel               │        │   - Rate Limiting             │
    └───────────────┬───────────────┘        └────────────────────────────────┘        └───────────────────────────────┘
                    │
    ┌───────────────▼───────────────┐
    │  Module 2: Feature Engineering │
    │                               │
    │   - 77 Network Features       │
    │   - Standard Scaling          │
    │   - Kafka Consumer            │
    └───────────────┬───────────────┘
                    │
                    │  Apache Kafka
    ┌───────────────▼───────────────┐
    │    Module 1: Data Ingestion   │
    │    (localhost:8000)           │
    │                               │
    │   - CICIDS2018 Dataset        │
    │   - Log Replay Scripts        │
    │   - Kafka Producer            │
    └───────────────────────────────┘
```

## Features

### 🔍 Anomaly Detection
- Deep learning autoencoder trained on benign network traffic
- 77-dimensional feature vectors from CICIDS2018 dataset
- Real-time anomaly scoring with configurable thresholds

### 🧠 RAG Explainability
- Vector-based knowledge retrieval from security documents
- MITRE ATT&CK technique mapping
- Automated threat explanations and mitigation recommendations

### 📊 SOC Dashboard
- Real-time anomaly visualization
- Interactive threat analysis
- Integration with RAG for on-demand explanations

### 🔐 Production Security (Module 6)
- API Key authentication for protected endpoints
- Prompt injection detection and blocking
- Rate limiting (100 req/min per IP)
- Structured JSON logging with PII masking

### 📈 Observability (Module 6)
- Prometheus metrics for all services
- Pre-configured Grafana dashboards
- Container resource monitoring via cAdvisor

## Quick Start

### Prerequisites
- Docker & Docker Compose
- Python 3.10+
- 8GB+ RAM recommended

### Deploy Full Stack

```bash
# Clone and navigate to project
cd sb-proj

# Copy environment template
cp .env.example .env

# Edit .env to set your API_KEY_SECRET

# Start production stack
docker-compose -f docker-compose.prod.yml up --build -d

# Check services
docker ps
```

### Access Points

| Service | URL | Credentials |
|---------|-----|-------------|
| SOC Dashboard | http://localhost:8501 | - |
| Grafana | http://localhost:3000 | admin/admin |
| Prometheus | http://localhost:9090 | - |
| RAG API | http://localhost:8003 | API Key required |
| API Docs | http://localhost:8003/docs | - |

## Module Overview

| Module | Description | Port |
|--------|-------------|------|
| 1 - Ingestion | Kafka-based log ingestion from CICIDS2018 | 8000 |
| 2 - Feature Engineering | 77-feature extraction and scaling | - |
| 3 - Anomaly Detection | TensorFlow autoencoder inference | - |
| 4 - RAG Explainability | Vector search + LLM explanations | 8003 |
| 5 - Dashboard | Streamlit SOC interface | 8501 |
| 6 - Observability | Prometheus/Grafana + Security | 9090, 3000 |

## API Usage

### Health Check
```bash
curl http://localhost:8003/health
```

### Generate Threat Explanation (Authenticated)
```bash
curl -X POST http://localhost:8003/explain \
  -H "X-API-Key: dev-key-12345" \
  -H "Content-Type: application/json" \
  -d '{
    "source_ip": "192.168.1.100",
    "anomaly_score": 0.89,
    "top_features": {
      "port_entropy": 6.66,
      "conn_rate": 150.5
    },
    "attack_hypothesis": "Port scanning activity"
  }'
```

### Search Knowledge Base
```bash
curl "http://localhost:8003/knowledge/search?q=brute%20force&k=5"
```

## Security & Monitoring

### API Key Configuration

```bash
# In .env file
API_KEY_SECRET=your-secure-key-here
ENABLE_DEV_KEY=false  # Disable in production
```

### Viewing Metrics

1. Open Grafana at http://localhost:3000
2. Navigate to Dashboards → SOC AI System
3. View real-time:
   - Request rates and latencies
   - Anomaly detection counts
   - Security events (auth failures, rate limits)
   - Kafka message throughput

### Sample Structured Log

```json
{
  "timestamp": "2026-02-27T10:30:15Z",
  "level": "INFO",
  "service_name": "rag-service",
  "trace_id": "abc123",
  "message": "Explanation generated",
  "extra": {
    "source_ip": "192.168.***.***",
    "processing_time_ms": 450
  }
}
```

## Development

### Running Modules Individually

```bash
# Module 1 - Ingestion
cd module_1_ingestion
pip install -r requirements.txt
python -m uvicorn app.main:app --port 8000

# Module 4 - RAG
cd module_4_rag_explainability
pip install -r requirements.txt
python -m uvicorn app.main:app --port 8003

# Module 5 - Dashboard
cd module_5_dashboard
pip install -r requirements.txt
streamlit run app/dashboard.py
```

### Running Tests

```bash
# Module 1 tests
cd module_1_ingestion
pytest tests/

# Module 2 tests
cd module_2_feature_engineering
pytest tests/
```

## Docker Compose Files

| File | Description |
|------|-------------|
| `docker-compose.full.yml` | Development stack (no monitoring) |
| `docker-compose.prod.yml` | Production stack with Prometheus/Grafana |

## Environment Variables

| Variable | Default | Description |
|----------|---------|-------------|
| `API_KEY_SECRET` | `dev-key-12345` | Primary API key |
| `ENABLE_DEV_KEY` | `true` | Enable dev key (disable in prod) |
| `LOG_LEVEL` | `INFO` | Logging verbosity |
| `RATE_LIMIT_PER_MINUTE` | `100` | API rate limit |
| `GRAFANA_PASSWORD` | `admin` | Grafana admin password |
| `LLM_PROVIDER` | `template` | LLM backend (template/openai) |

## Production Checklist

- [ ] Set secure `API_KEY_SECRET`
- [ ] Set `ENABLE_DEV_KEY=false`
- [ ] Change `GRAFANA_PASSWORD`
- [ ] Configure HTTPS reverse proxy
- [ ] Set up log aggregation (Loki/ELK)
- [ ] Configure alerting in Grafana
- [ ] Review resource limits in docker-compose.prod.yml

## Tech Stack

- **Backend**: FastAPI, Python 3.10
- **ML**: TensorFlow, Keras
- **Streaming**: Apache Kafka
- **Vector Store**: FAISS
- **Frontend**: Streamlit
- **Monitoring**: Prometheus, Grafana, cAdvisor
- **Containerization**: Docker, Docker Compose

## License

MIT License - See LICENSE file for details.

## Contributing

1. Fork the repository
2. Create a feature branch
3. Commit changes
4. Push to the branch
5. Create a Pull Request

---

**Module 6 Status**: ✅ Complete - System is Secure, Monitored, and Production-Ready.
