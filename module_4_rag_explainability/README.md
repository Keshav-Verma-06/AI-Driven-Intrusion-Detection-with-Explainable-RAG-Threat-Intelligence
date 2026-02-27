# Module 4: RAG-Based Threat Intelligence & Explainability

## Overview

This module provides **Explainable AI** for the threat detection pipeline by using Retrieval-Augmented Generation (RAG) to explain anomalies detected by Module 3. When an anomaly is flagged, this module:

1. **Retrieves** relevant threat intelligence from a curated knowledge base
2. **Generates** structured explanations with MITRE ATT&CK mapping
3. **Recommends** actionable mitigation steps

This transforms opaque anomaly scores into actionable security intelligence.

## Architecture

```
┌─────────────────────────────────────────────────────────────────────┐
│                        RAG Explainability Service                   │
├─────────────────────────────────────────────────────────────────────┤
│                                                                     │
│  ┌─────────────────┐    ┌─────────────────┐    ┌─────────────────┐ │
│  │  Alert Input    │ →  │  Vector Store   │ →  │   LLM Engine    │ │
│  │  (Module 3)     │    │  (FAISS+MiniLM) │    │ (Ollama/OpenAI) │ │
│  └─────────────────┘    └─────────────────┘    └─────────────────┘ │
│           │                     ↑                      ↓           │
│           │           ┌─────────────────┐    ┌─────────────────┐  │
│           └──────────→│ Knowledge Base  │    │ JSON Response   │  │
│                       │ MITRE/NIST/SOC  │    │ + MITRE Mapping │  │
│                       └─────────────────┘    └─────────────────┘  │
│                                                                     │
└─────────────────────────────────────────────────────────────────────┘
```

## Knowledge Base Contents

| Category | Documents | Description |
|----------|-----------|-------------|
| **MITRE ATT&CK** | T1046, T1498, T1110, T1048, T1071 | Attack techniques with detection patterns |
| **NIST SP 800-61** | Incident Handling Guide | Response procedures and severity classification |
| **SOC Playbooks** | Port Scan, DDoS, Brute Force | Step-by-step response procedures |
| **CVE Database** | 7 High-Profile CVEs | Real-world vulnerability examples |

## API Endpoints

### POST `/explain`
Generate RAG-based explanation for an anomaly alert.

**Request:**
```json
{
    "source_ip": "192.168.1.100",
    "anomaly_score": 0.89,
    "top_features": {
        "port_entropy": 6.66,
        "conn_rate": 150.5,
        "unique_dest_ports": 87
    },
    "attack_hypothesis": "Possible port scanning activity"
}
```

**Response:**
```json
{
    "attack_type": "Network Service Discovery (Port Scan)",
    "mitre_id": "T1046",
    "confidence": "HIGH",
    "risk_level": "MEDIUM-HIGH",
    "explanation": "High port entropy indicates reconnaissance activity...",
    "mitigation_steps": [
        "Block source IP at firewall",
        "Review exposed services",
        "Enable rate limiting"
    ],
    "cited_sources": [
        "MITRE ATT&CK T1046",
        "SOC Playbook: Port Scan Response"
    ],
    "processing_time_ms": 127.5
}
```

### GET `/knowledge/search?q=...`
Search the threat intelligence knowledge base.

### GET `/health`
Check service health (vector store and LLM status).

### GET `/mitre/techniques`
List available MITRE ATT&CK techniques in knowledge base.

## Feature-to-MITRE Mapping

The system maps anomalous features to MITRE ATT&CK techniques:

| Feature Pattern | Likely Technique | MITRE ID |
|-----------------|------------------|----------|
| High `port_entropy` | Network Service Discovery | T1046 |
| High `conn_rate` + multiple destinations | Network Denial of Service | T1498 |
| High `failed_auth_count` | Brute Force | T1110 |
| High `bytes_out` (asymmetric) | Exfiltration | T1048 |
| Regular `conn_interval` | C2 Beaconing | T1071 |

## Setup & Installation

### Prerequisites
- Python 3.10+
- pip or conda
- (Optional) Ollama for local LLM
- (Optional) OpenAI API key

### Quick Start

```bash
# Navigate to module directory
cd module_4_rag_explainability

# Create virtual environment
python -m venv venv
venv\Scripts\activate  # Windows
# source venv/bin/activate  # Linux/Mac

# Install dependencies
pip install -r requirements.txt

# Build knowledge base (creates chunks)
python scripts/build_knowledge_base.py

# Initialize vector store (creates FAISS index)
python scripts/init_vector_store.py

# Run the service
uvicorn app.main:app --host 0.0.0.0 --port 8003 --reload
```

### Docker Deployment

```bash
# Build and run
docker-compose up -d rag-service

# With local Ollama LLM
docker-compose --profile with-llm up -d
```

### Environment Variables

| Variable | Default | Description |
|----------|---------|-------------|
| `LLM_PROVIDER` | `local` | `local`, `ollama`, `openai`, or `template` |
| `OLLAMA_BASE_URL` | `http://localhost:11434` | Ollama server URL |
| `OLLAMA_MODEL` | `llama3.2:3b` | Ollama model name |
| `OPENAI_API_KEY` | None | OpenAI API key (if using GPT) |
| `API_PORT` | `8003` | Service port |

## LLM Provider Options

### 1. Template (Default/Fallback)
Rule-based response generation. No external dependencies.
```bash
LLM_PROVIDER=template
```

### 2. Ollama (Recommended for Offline)
Run Llama 3.2 locally for offline capability.
```bash
# Install Ollama
winget install ollama.ollama  # Windows
# or download from https://ollama.com

# Pull model
ollama pull llama3.2:3b

# Set environment
LLM_PROVIDER=ollama
OLLAMA_BASE_URL=http://localhost:11434
```

### 3. OpenAI (Best Quality)
Use GPT-4o-mini for highest quality explanations.
```bash
LLM_PROVIDER=openai
OPENAI_API_KEY=your-key-here
```

## Testing

### Run Full Pipeline Test
```bash
python scripts/test_full_pipeline.py
```

This test:
1. Verifies vector store with 20+ chunks
2. Tests retrieval for port scan, DDoS, brute force queries
3. Generates explanations for simulated alerts
4. Validates MITRE ID mapping and mitigation steps

### Expected Output
```
====================================================================
TEST SUMMARY
====================================================================
RAG Components Test: ✓ PASSED
Module 3 Integration: ✓ PASSED
Total Time: 2.34s

✓ MODULE 4 COMPLETE
System now provides explainable, actionable threat intelligence.
Ready for Module 5 (Dashboard & Human-in-the-Loop).
```

## Integration with Module 3

```python
# Example integration code
from module_3_anomaly_detection.app.inference import AnomalyDetector
import httpx

detector = AnomalyDetector()

# Get anomaly score
score, is_anomaly = detector.predict(feature_vector)

if is_anomaly:
    # Call RAG service
    response = httpx.post(
        "http://localhost:8003/explain",
        json={
            "source_ip": "192.168.1.100",
            "anomaly_score": score,
            "top_features": {"port_entropy": 6.66, "conn_rate": 150.5},
            "attack_hypothesis": None
        }
    )
    explanation = response.json()
    print(f"Attack: {explanation['attack_type']}")
    print(f"MITRE: {explanation['mitre_id']}")
    print(f"Mitigations: {explanation['mitigation_steps']}")
```

## Directory Structure

```
module_4_rag_explainability/
├── app/
│   ├── __init__.py
│   ├── config.py           # Configuration settings
│   ├── main.py             # FastAPI application
│   ├── vector_store.py     # FAISS vector store
│   └── llm_engine.py       # LLM integration
├── knowledge_base/
│   ├── T1046_Network_Service_Discovery.md
│   ├── T1498_Network_Denial_of_Service.md
│   ├── T1110_Brute_Force.md
│   ├── T1048_Exfiltration_Over_Alternative_Protocol.md
│   ├── T1071_Application_Layer_Protocol.md
│   ├── NIST_SP_800_61_Incident_Handling.md
│   ├── SOC_Playbook_Port_Scan_Response.md
│   ├── SOC_Playbook_DDoS_Mitigation.md
│   ├── SOC_Playbook_Brute_Force_Lockout.md
│   ├── CVE_Examples.md
│   └── raw_chunks/         # Processed chunks
├── vector_store/
│   ├── index.faiss         # FAISS index
│   └── index_metadata.pkl  # Document metadata
├── scripts/
│   ├── build_knowledge_base.py
│   ├── init_vector_store.py
│   └── test_full_pipeline.py
├── config/
├── requirements.txt
├── Dockerfile
├── docker-compose.yml
└── README.md
```

## Performance

| Metric | Target | Typical |
|--------|--------|---------|
| Retrieval Time | <500ms | ~50ms |
| Generation (Template) | <100ms | ~20ms |
| Generation (Ollama) | <5s | ~2s |
| Generation (OpenAI) | <3s | ~1s |
| End-to-End | <5s | <3s |

## Next Steps: Module 5

Module 5 will add:
- **Streamlit Dashboard** for visualizing alerts and explanations
- **Human-in-the-Loop** feedback for improving detection
- **Alert Management** with severity filtering
- **Playbook Automation** trigger points

---

**Module 4 Status: ✓ Complete**

The system now provides explainable, actionable threat intelligence with MITRE ATT&CK mapping, ready for SOC analyst consumption.
