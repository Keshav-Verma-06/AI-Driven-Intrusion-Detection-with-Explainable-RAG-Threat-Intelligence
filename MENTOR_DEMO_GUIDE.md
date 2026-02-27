# AI-Driven Intrusion Detection System - Mentor Demonstration Guide

## 📋 Table of Contents
1. [Project Overview](#1-project-overview)
2. [System Architecture](#2-system-architecture)
3. [Module-by-Module Walkthrough](#3-module-by-module-walkthrough)
4. [Live Demonstration Steps](#4-live-demonstration-steps)
5. [Technical Deep Dives](#5-technical-deep-dives)
6. [Key Design Decisions](#6-key-design-decisions)
7. [Q&A Preparation](#7-qa-preparation)

---

## 1. Project Overview

### What is this project?

**AI-SOC (AI-Driven Security Operations Center)** is an enterprise-grade intrusion detection system that combines:
- **Machine Learning** (Autoencoder neural network) for anomaly detection
- **RAG (Retrieval-Augmented Generation)** for explainable threat intelligence
- **Real-time streaming** architecture for production scalability

### Problem Statement

Traditional intrusion detection systems suffer from:
1. **High false positive rates** - Alert fatigue for SOC analysts
2. **Lack of explainability** - ML models are "black boxes"
3. **Inability to detect zero-day attacks** - Signature-based systems miss novel threats
4. **Poor integration** - Disparate tools that don't communicate

### Solution

This project addresses all four problems:
1. **Unsupervised learning** on benign traffic reduces false positives
2. **RAG with MITRE ATT&CK mapping** explains every alert
3. **Autoencoder-based detection** catches unknown attack patterns
4. **Unified pipeline** from ingestion to analyst dashboard

### Key Metrics

| Metric | Value |
|--------|-------|
| **Detection Recall** | 100% |
| **Precision** | 100% |
| **E2E Test Pass Rate** | 100% (9/9 tests) |
| **Features Engineered** | 77 network features |
| **Knowledge Documents** | 21 (MITRE, NIST, SOC Playbooks, CVEs) |

---

## 2. System Architecture

### High-Level Data Flow

```
┌──────────────────────────────────────────────────────────────────────────────┐
│                              DATA FLOW DIAGRAM                                │
└──────────────────────────────────────────────────────────────────────────────┘

   SECURITY LOGS              KAFKA STREAMING           ML PIPELINE
  ┌─────────────┐            ┌─────────────┐           ┌─────────────┐
  │ Firewall    │──┐         │             │           │ Feature     │
  │ Web Server  │──┼──►  API │  Message    │──────────►│ Engineering │
  │ System      │──┤  Gateway│  Queue      │           │ (77 dims)   │
  │ NetFlow     │──┘         │             │           └──────┬──────┘
  └─────────────┘            └─────────────┘                  │
                                                              ▼
                                                       ┌─────────────┐
   ANALYST DASHBOARD         RAG ENGINE                │ Autoencoder │
  ┌─────────────┐           ┌─────────────┐           │  Neural Net │
  │ Real-time   │◄──────────│ MITRE ATT&CK│◄──────────│ (Unsupervised)│
  │ Alert View  │           │ + NIST KB   │           └─────────────┘
  │ + Feedback  │           │ + LLM Engine│                  │
  └─────────────┘           └─────────────┘                  │
                                   ▲                        │
                                   │  Anomaly Alert         │
                                   └────────────────────────┘
```

### Module Responsibilities

| Module | Purpose | Technology Stack |
|--------|---------|-----------------|
| **Module 1** | Data Ingestion & Normalization | FastAPI, Kafka, Pydantic v2 |
| **Module 2** | Feature Engineering | Python, NumPy, Kafka Streams |
| **Module 3** | Anomaly Detection | TensorFlow, Autoencoder NN |
| **Module 4** | RAG Explainability | FAISS, Sentence Transformers |
| **Module 5** | SOC Dashboard | Streamlit |
| **Module 6** | Observability & Security | Prometheus, Grafana, Auth |

---

## 3. Module-by-Module Walkthrough

---

### 📥 Module 1: Data Ingestion & Normalization

**Purpose:** Accept heterogeneous security logs and normalize them for ML processing.

#### Key Talking Points:

1. **Multi-Source Ingestion**
   - Supports 4 log types: Firewall, Web, System, NetFlow
   - Each has a dedicated Pydantic schema for validation
   - Example: `FirewallLog`, `WebLog`, `SystemLog`, `FlowLog`

2. **Schema Normalization**
   - All logs convert to `UnifiedLog` format
   - Ensures consistent 77-dimensional feature vectors downstream
   - Preserves raw payload for RAG context

3. **Production Patterns**
   - **Circuit Breaker**: If Kafka is down, buffers in memory
   - **Exponential Backoff**: Retries failed sends intelligently
   - **Async I/O**: Non-blocking with `aiokafka`

#### Code to Show:

**File:** `module_1_ingestion/app/schemas.py`
```python
# Unified log schema - all log types normalize to this
class UnifiedLog(BaseModel):
    event_id: UUID
    timestamp: datetime
    log_type: LogType
    source_ip: str
    dest_ip: Optional[str]
    port: Optional[int]
    severity: float  # Normalized 0-1
    raw_payload: Dict[str, Any]  # Preserved for RAG
```

#### API Endpoints:
- `POST /ingest/firewall` - Firewall logs
- `POST /ingest/web` - Web server logs
- `POST /ingest/system` - System/syslog
- `POST /ingest/flow` - NetFlow/IPFIX data
- `GET /health` - Health check

---

### ⚙️ Module 2: Feature Engineering

**Purpose:** Transform raw logs into 77-dimensional numerical feature vectors.

#### Key Talking Points:

1. **Real-Time Stream Processing**
   - Consumes from Kafka `normalized_logs` topic
   - Sliding window per source IP for session aggregation
   - Produces to `ready_for_model` topic

2. **Features Computed** (8 key behavioral features):

   | Feature | What It Detects |
   |---------|----------------|
   | `conn_rate` | DDoS, Brute Force (connections/second) |
   | `byte_rate` | Data Exfiltration (bytes/second) |
   | `port_entropy` | Port Scanning (log₂ of unique ports) |
   | `error_ratio` | Failed auth attacks (denied/total) |
   | `avg_packet_size` | C2 Beacons (mean bytes per packet) |
   | `flow_duration_variance` | Scripted attacks (timing regularity) |
   | `unique_dest_count` | Lateral movement (unique destinations) |
   | `severity_mean` | Threat escalation (average severity) |

3. **Data Preprocessing**
   - Missing value imputation
   - StandardScaler normalization (μ=0, σ=1)
   - Outputs `features_scaled.npy` for ML

#### Why This Matters:
> "The autoencoder can't process raw logs - it needs numerical features. This module bridges the gap between raw security data and ML-ready input."

---

### 🧠 Module 3: Anomaly Detection

**Purpose:** Detect anomalies using an unsupervised Autoencoder neural network.

#### Key Talking Points:

1. **Why Autoencoder?**
   - **Trained ONLY on benign (normal) traffic**
   - Learns to reconstruct what "normal" looks like
   - Anomalies → High reconstruction error → Detection!
   - **Zero-day capable**: Doesn't need attack signatures

2. **Model Architecture**
   ```
   Input (77 features)
       ↓
   Encoder: 64 → 32 → [8] (bottleneck/latent space)
       ↓
   Decoder: 32 → 64 → 77
       ↓
   Output (reconstructed input)
   ```

3. **Detection Logic**
   ```python
   # Pseudocode
   reconstruction_error = MSE(input, output)
   if reconstruction_error > threshold:
       return "ANOMALY"
   else:
       return "BENIGN"
   ```

4. **Severity Classification**
   - **LOW**: error > threshold but < 1.5× threshold
   - **MEDIUM**: error ≥ 1.5× threshold but < 2× threshold
   - **HIGH**: error ≥ 2× threshold

#### Code to Show:

**File:** `module_3_anomaly_detection/app/inference.py`
```python
class AnomalyDetector:
    def detect(self, feature_vector) -> Dict:
        # Calculate reconstruction error
        reconstruction = self._model.predict(feature_vector)
        mse = np.mean((feature_vector - reconstruction) ** 2)
        
        return {
            "is_anomaly": mse > self._threshold,
            "anomaly_score": float(mse),
            "severity": self._classify_severity(mse),
            "confidence": self._calculate_confidence(mse)
        }
```

#### Performance Results:
| Metric | Value |
|--------|-------|
| Recall | 100% |
| Precision | 100% |
| F1-Score | 100% |
| False Positive Rate | 0% |

---

### 💡 Module 4: RAG Explainability

**Purpose:** Transform opaque anomaly scores into actionable threat intelligence.

#### Key Talking Points:

1. **The Explainability Problem**
   > "ML models saying 'this is 89% anomalous' isn't helpful. Analysts need to know: What attack? What technique? How to respond?"

2. **RAG Architecture**
   ```
   Anomaly Alert → Vector Similarity Search → Retrieved Context → LLM → Structured Explanation
   ```

3. **Knowledge Base**
   - **21 curated documents**:
     - 5 MITRE ATT&CK techniques (T1046, T1498, T1110, T1048, T1071)
     - 7 SOC Playbooks (Port Scan, DDoS, Brute Force response)
     - 2 NIST SP 800-61 guides
     - 7 CVE examples

4. **Feature-to-Attack Mapping**

   | Anomalous Feature | Likely Attack | MITRE ID |
   |-------------------|---------------|----------|
   | High `port_entropy` | Port Scanning | T1046 |
   | High `conn_rate` | Network DoS | T1498 |
   | High `failed_auth` | Brute Force | T1110 |
   | High `bytes_out` | Data Exfiltration | T1048 |
   | Regular `conn_interval` | C2 Beaconing | T1071 |

#### Sample API Response:
```json
{
    "attack_type": "Network Service Discovery (Port Scan)",
    "mitre_id": "T1046",
    "confidence": "HIGH",
    "risk_level": "MEDIUM-HIGH",
    "explanation": "High port entropy (6.66) indicates reconnaissance activity...",
    "mitigation_steps": [
        "Block source IP at firewall",
        "Review exposed services",
        "Enable rate limiting"
    ],
    "cited_sources": [
        "MITRE ATT&CK T1046",
        "SOC Playbook: Port Scan Response"
    ]
}
```

---

### 📊 Module 5: SOC Dashboard

**Purpose:** Beginner-friendly visual interface for SOC analysts.

#### Key Talking Points:

1. **Design Philosophy: "Clarity Over Complexity"**
   - Junior analyst-friendly
   - Visual gauges instead of raw numbers
   - Every technical term has a tooltip

2. **Dashboard Features**
   - **Real-time alert feed** with color-coded severity
   - **Deep dive panel** with RAG explanations
   - **MITRE ATT&CK mapping** for each alert
   - **Human-in-the-Loop feedback** (True Positive / False Positive)

3. **Color-Coded Risk Levels**
   - 🔴 **CRITICAL**: Red (score > 0.95)
   - 🟠 **HIGH**: Orange (score > 0.85)
   - 🟡 **MEDIUM**: Yellow (score > 0.70)
   - 🟢 **LOW**: Green (score > 0.50)

---

### 🔒 Module 6: Observability & Security

**Purpose:** Production hardening - security, monitoring, and resilience.

#### Key Talking Points:

1. **Security Features**
   - **API Key Authentication**: `X-API-Key` header required
   - **Prompt Injection Protection**: Blocks malicious LLM inputs
   - **Rate Limiting**: 100 requests/minute per IP
   - **PII Masking**: IP addresses masked in logs

2. **Observability Stack**
   - **Prometheus**: Metrics collection (8 targets)
   - **Grafana**: Pre-built SOC dashboards
   - **Structured Logging**: JSON format with trace IDs

3. **Resilience Patterns**
   - Docker health checks
   - Automatic container restarts
   - Resource limits (CPU/memory)

---

## 4. Live Demonstration Steps

### Pre-Demo Setup (5 minutes before)

```powershell
# Navigate to project
cd c:\Users\Keshav Verma\onediveNew\OneDrive\Desktop\TechStack\sb-proj

# Start all services with Docker
docker-compose -f docker-compose.prod.yml up -d

# Verify services are healthy
docker ps
```

---

### Demo Script (15-20 minutes)

#### Step 1: Show the Architecture (2 min)
- Open `README.md` and show the ASCII architecture diagram
- Explain the data flow from logs → ML → RAG → Dashboard

#### Step 2: Send Benign Traffic (2 min)

```powershell
# Send 10 benign firewall logs
cd module_1_ingestion
python scripts/log_replayer.py --file data/02-15-2018.csv --type flow --benign-only --rate 10
```

**Explain:** "These are normal network events. The autoencoder will see low reconstruction error."

#### Step 3: Trigger an Attack Simulation (3 min)

```powershell
# Method 1: Use curl to send a suspicious log
curl -X POST http://localhost:8000/ingest/firewall `
  -H "Content-Type: application/json" `
  -H "X-API-Key: dev-key-12345" `
  -d '{\"source_ip\": \"185.220.101.42\", \"dest_ip\": \"10.0.0.100\", \"dst_port\": 22, \"action\": \"deny\", \"protocol\": \"TCP\"}'

# Method 2: Run the full E2E test
cd ..
python scripts/final_e2e_test.py
```

**Explain:** 
- "This IP `185.220.101.42` simulates an external attacker"
- "The autoencoder detects high reconstruction error"
- "RAG maps this to MITRE ATT&CK T1046 (Port Scanning)"

#### Step 4: Show RAG Explanation (3 min)

```powershell
# Request RAG explanation
curl -X POST http://localhost:8003/explain `
  -H "Content-Type: application/json" `
  -H "X-API-Key: dev-key-12345" `
  -d '{\"source_ip\": \"185.220.101.42\", \"anomaly_score\": 0.92, \"top_features\": {\"port_entropy\": 7.2, \"conn_rate\": 200.0}, \"attack_hypothesis\": \"Port scanning activity\"}'
```

**Show the response and explain:**
- "attack_type": Maps to specific attack
- "mitre_id": MITRE ATT&CK reference (T1046)
- "mitigation_steps": Actionable response guidance
- "cited_sources": Evidence from knowledge base

#### Step 5: Open the Dashboard (3 min)

```
http://localhost:8501
```

**Walk through:**
1. Alert queue with severity badges
2. Click an alert to see deep dive
3. Show anomaly score gauge
4. Show RAG explanation panel
5. Demonstrate feedback buttons

#### Step 6: Show Grafana Monitoring (2 min)

```
http://localhost:3000
Username: admin
Password: admin
```

**Show:**
- Request rate graphs
- Error rates
- Container resource usage

#### Step 7: Show Security Features (2 min)

```powershell
# Try without API key - should fail
curl http://localhost:8003/explain -X POST -d '{}'

# Show rate limiting in action (run multiple times)
# Show prompt injection - will be blocked
```

---

## 5. Technical Deep Dives

### Deep Dive 1: Why Autoencoder for Anomaly Detection?

**Traditional Approach (Supervised Learning)**
- Requires labeled attack data
- Can only detect known attack patterns
- Misses zero-day/novel attacks

**Our Approach (Unsupervised Autoencoder)**
- Trained ONLY on benign data
- Learns "what normal looks like"
- Anything that doesn't fit = anomaly
- Zero-day capable!

**Mathematical Intuition:**
```
Normal Traffic → Autoencoder → Low Reconstruction Error → "Normal"
Attack Traffic → Autoencoder → HIGH Reconstruction Error → "Anomaly!"
```

### Deep Dive 2: RAG vs. Pure LLM

**Why RAG instead of just asking an LLM?**

| Pure LLM | RAG + LLM |
|----------|-----------|
| May hallucinate attack names | Grounded in our knowledge base |
| Generic responses | Context-specific to our alerts |
| No citation | Cites specific MITRE/NIST docs |
| Inconsistent | Deterministic source retrieval |

**RAG ensures explainability is trustworthy and auditable.**

### Deep Dive 3: Feature Engineering Decisions

**Q: Why these 8 features?**

Each feature detects specific attack patterns:
- `port_entropy`: High diversity of ports = reconnaissance/scanning
- `conn_rate`: Sudden spike = DDoS or brute force
- `error_ratio`: Many failures = credential stuffing
- `byte_rate asymmetry`: More out than in = exfiltration

**Q: Why StandardScaler?**

Neural networks work best with normalized input. StandardScaler ensures:
- Mean = 0, Std Dev = 1
- All features on same scale
- Prevents any single feature from dominating

---

## 6. Key Design Decisions

### Decision 1: Kafka for Message Queue

**Why Kafka?**
- Handles high throughput (100K+ events/sec)
- Replay capability (can reprocess historical data)
- Decouples producers from consumers
- Industry standard for security event streaming

### Decision 2: Pydantic v2 for Validation

**Why Pydantic?**
- 5-50x faster than v1
- Type safety catches bad data at ingestion
- Easy serialization to JSON for Kafka

### Decision 3: FAISS for Vector Store

**Why FAISS?**
- Facebook's AI Similarity Search library
- Handles millions of vectors efficiently
- No external database required
- Production-proven at scale

### Decision 4: Streamlit for Dashboard

**Why Streamlit?**
- Rapid prototyping (pure Python)
- Built-in widgets and charting
- Easy deployment with Docker
- Perfect for internal SOC tools

---

## 7. Q&A Preparation

### Likely Questions & Answers

**Q1: "How does the autoencoder detect zero-day attacks?"**
> A: It doesn't know what attacks look like - it knows what NORMAL looks like. Any deviation from learned normal patterns triggers an alert. This is the power of unsupervised learning.

**Q2: "What if the model gets stale?"**
> A: The dashboard has feedback buttons. When analysts mark false positives, we can retrain the model on updated benign traffic. The modular architecture makes this easy.

**Q3: "How would this scale in production?"**
> A: 
> - Kafka handles horizontal scaling (add partitions)
> - Autoencoder inference is batch-able (GPU optional)
> - RAG uses FAISS which scales to millions of vectors
> - Docker Compose can be replaced with Kubernetes

**Q4: "Why not use a commercial SIEM?"**
> A: This demonstrates understanding of the entire pipeline. Commercial SIEMs are black boxes. This project shows:
> - How feature engineering works
> - How ML anomaly detection works
> - How RAG provides explainability
> - How to build production-ready systems

**Q5: "What's the latency end-to-end?"**
> A: 
> - Log ingestion: ~5ms
> - Feature computation: ~10ms
> - Autoencoder inference: ~2ms
> - RAG explanation: ~100-500ms (LLM dependent)
> - Total: Sub-second for alerting, <1s for full explanation

**Q6: "How do you handle prompt injection in the RAG?"**
> A: Module 6 includes input sanitization middleware that:
> - Detects common injection patterns
> - Blocks suspicious inputs before they reach the LLM
> - Logs attempts for security audit

---

## Quick Reference Card

### URLs When Running

| Service | URL |
|---------|-----|
| Ingestion API | http://localhost:8000 |
| API Docs | http://localhost:8000/docs |
| RAG API | http://localhost:8003 |
| RAG Docs | http://localhost:8003/docs |
| Dashboard | http://localhost:8501 |
| Prometheus | http://localhost:9090 |
| Grafana | http://localhost:3000 |

### API Key

```
X-API-Key: dev-key-12345
```

### Quick Commands

```powershell
# Start everything
docker-compose -f docker-compose.prod.yml up -d

# Check status
docker-compose -f docker-compose.prod.yml ps

# View logs
docker-compose -f docker-compose.prod.yml logs -f

# Run E2E test
python scripts/final_e2e_test.py

# Stop everything
docker-compose -f docker-compose.prod.yml down
```

---

## Presentation Tips

1. **Start with the problem** - Don't jump into code. Explain why SOC teams struggle today.

2. **Show, don't tell** - The live demo is more impressive than slides.

3. **Use the dashboard** - It's the most visual part. Let the mentor interact with it.

4. **Emphasize the "why"** - For each module, explain WHY this design choice.

5. **Be ready to dive deep** - Have VS Code open to show code when asked.

6. **End with the metrics** - 100% recall, 100% precision, 100% E2E tests passing.

---

*Good luck with your demonstration! 🎯*
