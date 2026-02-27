# Module 1: Scalable Data Ingestion & Normalization Layer

[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/downloads/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.109+-green.svg)](https://fastapi.tiangolo.com/)
[![Kafka](https://img.shields.io/badge/Kafka-3.6+-red.svg)](https://kafka.apache.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

## Overview

This module provides the foundation for an **AI-Driven Intrusion Detection System with Explainable RAG Threat Intelligence**. It implements a high-throughput, fault-tolerant streaming pipeline for ingesting heterogeneous security logs from multiple sources.

### Architecture

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                           Security Log Sources                               │
├──────────────┬──────────────┬──────────────┬──────────────────────────────────┤
│   Firewall   │  Web Server  │   System     │    Network Flow                  │
│   (ASA/pf)   │  (Nginx/IIS) │   (syslog)   │    (NetFlow/IPFIX)               │
└──────┬───────┴──────┬───────┴──────┬───────┴──────────────┬───────────────────┘
       │              │              │                      │
       v              v              v                      v
┌─────────────────────────────────────────────────────────────────────────────┐
│                    FastAPI Gateway + Pydantic Validation                     │
│                                                                             │
│  POST /ingest/firewall    POST /ingest/web    POST /ingest/system          │
│  POST /ingest/flow        GET /health         GET /metrics                  │
└─────────────────────────────────────────────────────────────────────────────┘
       │
       v
┌─────────────────────────────────────────────────────────────────────────────┐
│                        Schema Normalization Layer                            │
│                                                                             │
│  FirewallLog ──┐                                                           │
│  WebLog ───────┼──> UnifiedLog ──> JSON Serialization                      │
│  SystemLog ────┤          │                                                │
│  FlowLog ──────┘          └──> raw_payload preservation for RAG            │
└─────────────────────────────────────────────────────────────────────────────┘
       │
       v
┌─────────────────────────────────────────────────────────────────────────────┐
│                    Async Kafka Producer (aiokafka)                           │
│                                                                             │
│  • Exponential backoff retry logic                                          │
│  • Circuit breaker for fault tolerance                                      │
│  • In-memory buffer for graceful degradation                                │
└─────────────────────────────────────────────────────────────────────────────┘
       │
       v
┌─────────────────────────────────────────────────────────────────────────────┐
│                         Kafka Topic: normalized_logs                         │
│                              (3 partitions)                                  │
└─────────────────────────────────────────────────────────────────────────────┘
       │
       v
   [Module 2: Anomaly Detection (Autoencoder)]
       │
       v
   [Module 3: RAG-based Threat Explanation]
```

## Features

- **Multi-source Ingestion**: Accept logs from Firewall, Web Server, System, and Network Flow sources
- **Schema Validation**: Pydantic v2 models with strict type checking and validation
- **Normalization**: Unified schema for consistent ML model input
- **High Throughput**: Async I/O with aiokafka for non-blocking production
- **Fault Tolerance**: Circuit breaker pattern with exponential backoff retries
- **Graceful Degradation**: In-memory buffering when Kafka is unavailable
- **Observability**: Health checks and Prometheus-style metrics endpoints
- **Docker Ready**: Complete docker-compose setup with Kafka and Zookeeper

## Quick Start

### Prerequisites

- Python 3.11+
- Docker and Docker Compose
- (Optional) CICIDS2017 dataset for realistic testing

### 1. Clone and Setup

```bash
cd module_1_ingestion

# Copy environment configuration
cp .env.example .env

# Install dependencies (for local development)
pip install -r requirements.txt
```

### 2. Start with Docker Compose

```bash
# Start all services (Zookeeper, Kafka, App)
docker-compose up --build -d

# View logs
docker-compose logs -f app

# Check health
curl http://localhost:8000/health
```

### 3. Generate Sample Data

```bash
# Generate sample CSV files for testing
python scripts/generate_sample_data.py --rows 100

# Output:
# data/sample_firewall.csv
# data/sample_web.csv
```

### 4. Run the Log Replayer

```bash
# Replay firewall logs from CSV
python scripts/log_replayer.py --file data/sample_firewall.csv --type firewall --rate 50

# Or generate synthetic traffic
python scripts/log_replayer.py --synthetic --count 500 --rate 100
```

### 5. View Kafka UI (Optional)

```bash
# Start with UI profile
docker-compose --profile ui up -d

# Open http://localhost:8080 in browser
```

## API Endpoints

### Ingestion Endpoints

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/ingest/firewall` | POST | Ingest firewall log events |
| `/ingest/web` | POST | Ingest web server access logs |
| `/ingest/system` | POST | Ingest system/OS event logs |
| `/ingest/flow` | POST | Ingest network flow data |

### Health & Monitoring

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/health` | GET | Health check for load balancers |
| `/metrics` | GET | Prometheus-style metrics |
| `/docs` | GET | Swagger UI documentation |
| `/redoc` | GET | ReDoc documentation |

## Example Requests

### Firewall Log

```bash
curl -X POST http://localhost:8000/ingest/firewall \
  -H "Content-Type: application/json" \
  -d '{
    "src_ip": "192.168.1.100",
    "dst_ip": "10.0.0.1",
    "port": 443,
    "action": "allow",
    "packet_count": 10,
    "bytes": 2048,
    "protocol": "TCP"
  }'
```

### Web Log

```bash
curl -X POST http://localhost:8000/ingest/web \
  -H "Content-Type: application/json" \
  -d '{
    "src_ip": "203.0.113.50",
    "url": "/api/login",
    "method": "POST",
    "status_code": 200,
    "user_agent": "Mozilla/5.0",
    "response_time": 150
  }'
```

### System Log

```bash
curl -X POST http://localhost:8000/ingest/system \
  -H "Content-Type: application/json" \
  -d '{
    "hostname": "web-server-01",
    "event_id": "4625",
    "severity": "warning",
    "message": "Failed login attempt from admin user",
    "source_ip": "192.168.1.100"
  }'
```

### Flow Log

```bash
curl -X POST http://localhost:8000/ingest/flow \
  -H "Content-Type: application/json" \
  -d '{
    "src_ip": "192.168.1.100",
    "dst_ip": "10.0.0.1",
    "session_duration": 3600,
    "byte_delta": 102400,
    "connection_count": 50,
    "protocol": "TCP",
    "dst_port": 443
  }'
```

### Health Check

```bash
curl http://localhost:8000/health
```

Response:
```json
{
  "status": "healthy",
  "api": "up",
  "kafka": "connected",
  "version": "1.0.0"
}
```

## Configuration

All configuration is managed via environment variables. See `.env.example` for all options.

### Key Configuration Options

| Variable | Default | Description |
|----------|---------|-------------|
| `KAFKA_BOOTSTRAP_SERVERS` | `localhost:9093` | Kafka broker addresses |
| `KAFKA_TOPIC_NORMALIZED_LOGS` | `normalized_logs` | Target Kafka topic |
| `CIRCUIT_BREAKER_THRESHOLD` | `5` | Failures before circuit opens |
| `MEMORY_BUFFER_MAX_SIZE` | `10000` | Max logs to buffer in memory |
| `LOG_LEVEL` | `INFO` | Logging verbosity |

## Testing

```bash
# Run all tests
pytest tests/ -v

# Run with coverage
pytest tests/ --cov=app --cov-report=html

# Run specific test file
pytest tests/test_schemas.py -v
```

## Project Structure

```
module_1_ingestion/
├── app/
│   ├── __init__.py          # Package initialization
│   ├── main.py              # FastAPI entry point with lifecycle management
│   ├── schemas.py           # Pydantic v2 models (Input-specific & Unified)
│   ├── kafka_producer.py    # Async Kafka producer with circuit breaker
│   ├── config.py            # Settings via pydantic-settings
│   └── utils.py             # Helper functions (timestamp, IP validation)
├── scripts/
│   ├── log_replayer.py      # Traffic simulation from CSV/synthetic
│   └── generate_sample_data.py  # Sample data generation
├── tests/
│   ├── __init__.py
│   ├── test_schemas.py      # Unit tests for validation logic
│   └── test_ingestion.py    # Integration tests for API endpoints
├── data/
│   └── .gitkeep             # Placeholder for datasets
├── docker-compose.yml       # Docker orchestration
├── Dockerfile               # Multi-stage build for Python 3.11
├── requirements.txt         # Python dependencies
├── .env.example             # Configuration template
└── README.md                # This file
```

## Unified Log Schema

All log types are normalized to the `UnifiedLog` schema for consistent processing:

```json
{
  "event_id": "550e8400-e29b-41d4-a716-446655440000",
  "source_ip": "192.168.1.100",
  "dest_ip": "10.0.0.1",
  "port": 443,
  "protocol": "TCP",
  "action": "allow",
  "bytes_transferred": 2048,
  "timestamp": "2024-01-15T10:30:00+00:00",
  "log_type": "firewall",
  "severity_numeric": 2,
  "raw_payload": {
    "original_field": "preserved_value"
  }
}
```

## Design Decisions

### Why Async I/O?
- Zero-Day detection requires real-time ingestion at scale
- Blocking I/O would create bottlenecks during traffic spikes
- aiokafka enables efficient handling of thousands of concurrent connections

### Why Circuit Breaker?
- Prevents cascade failures when Kafka is temporarily unavailable
- Allows the system to fail gracefully rather than crash
- Automatic recovery when Kafka comes back online

### Why Raw Payload Preservation?
- RAG-based threat explanation needs original context
- Enables forensic analysis without data loss
- Supports schema evolution without breaking existing data

### Why Pydantic v2?
- 5-50x performance improvement over v1
- Native JSON schema generation for OpenAPI
- Strict mode catches data quality issues early

## Troubleshooting

### Kafka Connection Issues

```bash
# Check Kafka is running
docker-compose logs kafka

# Verify topic exists
docker-compose exec kafka kafka-topics.sh \
  --bootstrap-server localhost:9092 \
  --list

# Create topic manually if needed
docker-compose exec kafka kafka-topics.sh \
  --bootstrap-server localhost:9092 \
  --create --topic normalized_logs \
  --partitions 3 --replication-factor 1
```

### API Not Responding

```bash
# Check application logs
docker-compose logs -f app

# Verify health endpoint
curl -v http://localhost:8000/health

# Check if port is in use
netstat -an | findstr :8000
```

### Memory Issues

If you see high memory usage, check the buffer size:
```bash
# Reduce buffer size in .env
MEMORY_BUFFER_MAX_SIZE=1000
```

## Next Steps

After Module 1 is running:

1. **Module 2: Anomaly Detection** - Consume from `normalized_logs` topic, train autoencoder
2. **Module 3: RAG Threat Intelligence** - Vector database for threat context retrieval
3. **Module 4: Alert Dashboard** - Real-time visualization and alerting

## License

MIT License - See LICENSE file for details.

## Contributing

1. Fork the repository
2. Create a feature branch
3. Add tests for new functionality
4. Submit a pull request

---

Built for the AI-Driven Intrusion Detection System project.
