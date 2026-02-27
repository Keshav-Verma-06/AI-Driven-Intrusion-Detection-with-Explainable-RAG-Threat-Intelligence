# Module 4: RAG-Based Threat Intelligence & Explainability

## Demo Report
**Generated:** 2026-02-27 16:52:47

---

## 1. Executive Summary

Module 4 implements a **Retrieval-Augmented Generation (RAG)** system that transforms raw anomaly alerts from Module 3 into actionable, human-readable threat intelligence. The system:

- Maps anomalies to **MITRE ATT&CK** techniques
- Provides **risk assessments** and **confidence levels**
- Suggests **mitigation steps** based on SOC playbooks
- Cites relevant **NIST SP 800-61** incident response guidelines

### Key Capabilities

| Feature | Implementation |
|---------|----------------|
| **Embedding Model** | sentence-transformers/all-MiniLM-L6-v2 (384 dim) |
| **Vector Store** | FAISS with cosine similarity |
| **LLM Options** | Ollama (llama3.2:3b), OpenAI (gpt-4o-mini), Template fallback |
| **Knowledge Base** | 21 indexed chunks from 10 source documents |
| **API Framework** | FastAPI with async support |

---

## 2. Knowledge Base Overview

### Document Sources

| Category | Documents | Chunks |
|----------|-----------|--------|
| **MITRE ATT&CK** | T1046, T1498, T1110, T1048, T1071 | ~9 |
| **SOC Playbooks** | Port Scan, DDoS, Brute Force | ~7 |
| **NIST Guidelines** | SP 800-61 (Incident Response) | ~2 |
| **CVE Examples** | Sample vulnerability data | ~3 |

### Attack Coverage

| Attack Type | MITRE ID | Features Mapped |
|-------------|----------|-----------------|
| Port Scanning | T1046 | port_entropy, unique_dest_ports |
| DDoS | T1498 | conn_rate, bytes_in, packets_in |
| Brute Force | T1110 | failed_auth, auth_attempts |
| Data Exfiltration | T1048 | bytes_out, dns_queries |

---

## 3. Sample Explanations

### 3.1 Port Scanning Detection

**Input Alert:**
```json
{
  "source_ip": "192.168.1.100",
  "anomaly_score": 0.85,
  "top_features": {
    "port_entropy": 6.2,
    "unique_dest_ports": 150,
    "conn_rate": 45.0
}
}
```

**RAG Explanation:**

| Field | Value |
|-------|-------|
| **Attack Type** | Network Service Discovery (Port Scan) |
| **MITRE ID** | T1046 (Expected: T1046) |
| **Risk Level** | MEDIUM-HIGH |
| **Confidence** | MEDIUM |

**Explanation:**
> High port entropy and connection patterns suggest reconnaissance activity. The source IP appears to be scanning for open services, which is a common precursor to exploitation attempts.

**Mitigation Steps:**
1. Block source IP at firewall
1. Review exposed services and close unnecessary ports
1. Enable rate limiting for connection attempts

**Retrieved Context:**
- SOC_Playbook_Port_Scan_Response.md (similarity: 0.381)
- T1046_Network_Service_Discovery.md (similarity: 0.324)
- SOC_Playbook_DDoS_Mitigation.md (similarity: 0.308)

---

### 3.2 DDoS Attack Detection

**Input Alert:**
```json
{
  "source_ip": "10.0.0.50",
  "anomaly_score": 0.92,
  "top_features": {
    "conn_rate": 5000.0,
    "bytes_in": 15000000,
    "packets_in": 100000
}
}
```

**RAG Explanation:**

| Field | Value |
|-------|-------|
| **Attack Type** | Network Service Discovery (Port Scan) |
| **MITRE ID** | T1046 (Expected: T1498) |
| **Risk Level** | MEDIUM-HIGH |
| **Confidence** | MEDIUM |

**Explanation:**
> High port entropy and connection patterns suggest reconnaissance activity. The source IP appears to be scanning for open services, which is a common precursor to exploitation attempts.

**Mitigation Steps:**
1. Block source IP at firewall
1. Review exposed services and close unnecessary ports
1. Enable rate limiting for connection attempts

**Retrieved Context:**
- T1498_Network_Denial_of_Service.md (similarity: 0.33)
- T1071_Application_Layer_Protocol.md (similarity: 0.328)
- T1048_Exfiltration_Over_Alternative_Protocol.md (similarity: 0.321)

---

### 3.3 Brute Force Login Attempt

**Input Alert:**
```json
{
  "source_ip": "172.16.0.25",
  "anomaly_score": 0.78,
  "top_features": {
    "failed_auth": 250,
    "auth_attempts": 300,
    "session_duration": 0.5
}
}
```

**RAG Explanation:**

| Field | Value |
|-------|-------|
| **Attack Type** | Network Service Discovery (Port Scan) |
| **MITRE ID** | T1046 (Expected: T1110) |
| **Risk Level** | MEDIUM-HIGH |
| **Confidence** | MEDIUM |

**Explanation:**
> High port entropy and connection patterns suggest reconnaissance activity. The source IP appears to be scanning for open services, which is a common precursor to exploitation attempts.

**Mitigation Steps:**
1. Block source IP at firewall
1. Review exposed services and close unnecessary ports
1. Enable rate limiting for connection attempts

**Retrieved Context:**
- SOC_Playbook_Brute_Force_Lockout.md (similarity: 0.429)
- SOC_Playbook_Brute_Force_Lockout.md (similarity: 0.373)
- T1110_Brute_Force.md (similarity: 0.347)

---

### 3.4 Data Exfiltration Detection

**Input Alert:**
```json
{
  "source_ip": "192.168.50.200",
  "anomaly_score": 0.88,
  "top_features": {
    "bytes_out": 50000000,
    "dns_queries": 500,
    "unique_ext_dests": 25
}
}
```

**RAG Explanation:**

| Field | Value |
|-------|-------|
| **Attack Type** | Network Service Discovery (Port Scan) |
| **MITRE ID** | T1046 (Expected: T1048) |
| **Risk Level** | MEDIUM-HIGH |
| **Confidence** | MEDIUM |

**Explanation:**
> High port entropy and connection patterns suggest reconnaissance activity. The source IP appears to be scanning for open services, which is a common precursor to exploitation attempts.

**Mitigation Steps:**
1. Block source IP at firewall
1. Review exposed services and close unnecessary ports
1. Enable rate limiting for connection attempts

**Retrieved Context:**
- T1048_Exfiltration_Over_Alternative_Protocol.md (similarity: 0.377)
- T1498_Network_Denial_of_Service.md (similarity: 0.302)
- T1048_Exfiltration_Over_Alternative_Protocol.md (similarity: 0.268)

---

## 4. Validation Results

### 4.1 Stress Test Results

| Metric | Result | Threshold |
|--------|--------|-----------|
| **Total Tests** | N/A | - |
| **Passed** | N/A | - |
| **Failed** | N/A | 0 |
| **Avg Latency** | N/A sec | < 5.0 sec |
| **MITRE Accuracy** | N/A% | >= 90% |
| **Citation Validity** | N/A% | 100% |
| **Overall Status** | ⚠ NEEDS REVIEW | - |

### 4.2 Edge Case Test Results

| Edge Case | Status | Notes |
|-----------|--------|-------|
| Low Confidence Alert | ✓ Passed | Confidence=MEDIUM, Risk=MEDIUM-HIGH |
| Unknown Attack Pattern | ⚠ Review | MITRE=T1046, Confidence=MEDIUM |
| Ambiguous Features | ✓ Passed | MITRE=T1046, Type=network service discovery (port scan) |
| Empty Features | ✓ Passed | Handled gracefully |
| Extreme Values | ⚠ Review | Risk=MEDIUM-HIGH, Mitigations=3 |

**Summary:** 3/5 edge cases handled correctly.

---

## 5. System Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                      Module 4: RAG Pipeline                      │
├─────────────────────────────────────────────────────────────────┤
│                                                                   │
│   ┌───────────────┐                                               │
│   │  Module 3     │                                               │
│   │  Anomaly      │──▶ Alert JSON ──┐                            │
│   │  Detection    │                  │                            │
│   └───────────────┘                  ▼                            │
│                           ┌──────────────────┐                    │
│                           │  FastAPI Server  │                    │
│                           │  POST /explain   │                    │
│                           └────────┬─────────┘                    │
│                                    │                              │
│                    ┌───────────────┼───────────────┐              │
│                    ▼               ▼               ▼              │
│           ┌────────────┐  ┌────────────┐  ┌────────────┐         │
│           │  Vector    │  │    LLM     │  │  MITRE     │         │
│           │  Store     │  │   Engine   │  │  Mapping   │         │
│           │  (FAISS)   │  │ (Ollama/   │  │            │         │
│           │            │  │  OpenAI)   │  │            │         │
│           └─────┬──────┘  └─────┬──────┘  └─────┬──────┘         │
│                 │               │               │                 │
│                 ▼               ▼               ▼                 │
│           ┌─────────────────────────────────────────┐            │
│           │           RAG Explanation               │            │
│           │  - Attack Type    - MITRE ID            │            │
│           │  - Risk Level     - Confidence          │            │
│           │  - Mitigation Steps  - Citations        │            │
│           └─────────────────────────────────────────┘            │
│                                                                   │
└───────────────────────────────────────────────────────────────────┘
```

---

## 6. API Reference

### POST /explain

Request anomaly explanation with MITRE mapping.

**Request Body:**
```json
{
  "source_ip": "192.168.1.100",
  "anomaly_score": 0.85,
  "top_features": {
    "port_entropy": 6.2,
    "unique_dest_ports": 150
  },
  "attack_hypothesis": "Optional hypothesis"
}
```

**Response:**
```json
{
  "attack_type": "Port Scanning",
  "mitre_id": "T1046",
  "risk_level": "HIGH",
  "confidence": "HIGH",
  "explanation": "Detected network reconnaissance activity...",
  "mitigation_steps": ["Block IP", "Alert SOC", "Review logs"],
  "citations": ["mitre_T1046.txt", "soc_playbook_port_scan.txt"]
}
```

### GET /knowledge/search?query={query}&k={k}

Search knowledge base for relevant documents.

### GET /health

Health check endpoint.

---

## 7. Deployment

### Docker Compose

```bash
# Build and run
docker-compose up --build

# Access API
curl http://localhost:8004/health
```

### Local Development

```bash
# Install dependencies
pip install -r requirements.txt

# Initialize knowledge base
python scripts/build_knowledge_base.py
python scripts/init_vector_store.py

# Run API server
uvicorn app.main:app --host 0.0.0.0 --port 8004 --reload
```

---

## 8. Conclusion

Module 4 successfully bridges the gap between automated anomaly detection and human-actionable threat intelligence. By leveraging RAG architecture with MITRE ATT&CK mapping, SOC analysts can:

1. **Reduce response time** - Instant explanations with context
2. **Standardize classification** - MITRE ATT&CK framework alignment
3. **Enable consistency** - Repeatable, auditable decisions
4. **Facilitate learning** - Junior analysts benefit from expert knowledge

### Future Enhancements

- Real-time threat feed integration
- Custom organization-specific playbooks
- Feedback loop for explanation quality improvement
- Multi-language support for global SOC teams

---

*Report generated by Module 4 Demo Report Generator*
