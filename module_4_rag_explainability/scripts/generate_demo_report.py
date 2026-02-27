"""
Demo Report Generator for Module 4 - RAG Explainability
========================================================
Generates a comprehensive presentation-ready report.
"""
import asyncio
import sys
import json
from pathlib import Path
from typing import Dict, List, Any
from datetime import datetime

# Add paths
sys.path.insert(0, str(Path(__file__).parent.parent / "app"))


async def generate_sample_explanations() -> List[Dict[str, Any]]:
    """Generate sample explanations for each attack type."""
    from vector_store import VectorStore
    from llm_engine import LLMEngine
    
    store = VectorStore()
    store.load("index")
    llm_engine = LLMEngine()
    
    # Define showcase scenarios
    scenarios = [
        {
            "name": "Port Scanning Detection",
            "alert": {
                "source_ip": "192.168.1.100",
                "anomaly_score": 0.85,
                "top_features": {
                    "port_entropy": 6.2,
                    "unique_dest_ports": 150,
                    "conn_rate": 45.0
                },
                "attack_hypothesis": "Network reconnaissance using port scanning"
            },
            "expected_mitre": "T1046"
        },
        {
            "name": "DDoS Attack Detection",
            "alert": {
                "source_ip": "10.0.0.50",
                "anomaly_score": 0.92,
                "top_features": {
                    "conn_rate": 5000.0,
                    "bytes_in": 15000000,
                    "packets_in": 100000
                },
                "attack_hypothesis": "Volumetric DDoS attack"
            },
            "expected_mitre": "T1498"
        },
        {
            "name": "Brute Force Login Attempt",
            "alert": {
                "source_ip": "172.16.0.25",
                "anomaly_score": 0.78,
                "top_features": {
                    "failed_auth": 250,
                    "auth_attempts": 300,
                    "session_duration": 0.5
                },
                "attack_hypothesis": "Credential brute force attack"
            },
            "expected_mitre": "T1110"
        },
        {
            "name": "Data Exfiltration Detection",
            "alert": {
                "source_ip": "192.168.50.200",
                "anomaly_score": 0.88,
                "top_features": {
                    "bytes_out": 50000000,
                    "dns_queries": 500,
                    "unique_ext_dests": 25
                },
                "attack_hypothesis": "Potential data exfiltration"
            },
            "expected_mitre": "T1048"
        }
    ]
    
    results = []
    
    for scenario in scenarios:
        query = " ".join(scenario["alert"]["top_features"].keys())
        context = store.retrieve_top_k(query, k=3)
        explanation = await llm_engine.generate_explanation(scenario["alert"], context)
        
        results.append({
            "scenario_name": scenario["name"],
            "expected_mitre": scenario["expected_mitre"],
            "input_alert": scenario["alert"],
            "rag_explanation": explanation,
            "retrieved_context": [
                {
                    "source": c.get("metadata", {}).get("source", "unknown"),
                    "score": round(c.get("similarity_score", 0), 3)
                }
                for c in context
            ]
        })
    
    return results


def load_test_results() -> Dict[str, Any]:
    """Load stress test and edge case results if available."""
    reports_dir = Path(__file__).parent.parent / "reports"
    
    results = {
        "stress_test": None,
        "edge_cases": None
    }
    
    stress_file = reports_dir / "stress_test_results.json"
    if stress_file.exists():
        with open(stress_file) as f:
            results["stress_test"] = json.load(f)
    
    edge_file = reports_dir / "edge_case_results.json"
    if edge_file.exists():
        with open(edge_file) as f:
            results["edge_cases"] = json.load(f)
    
    return results


def generate_markdown_report(
    sample_explanations: List[Dict[str, Any]],
    test_results: Dict[str, Any]
) -> str:
    """Generate the full markdown report."""
    
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    
    report = f"""# Module 4: RAG-Based Threat Intelligence & Explainability

## Demo Report
**Generated:** {timestamp}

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

"""

    for i, sample in enumerate(sample_explanations, 1):
        exp = sample["rag_explanation"]
        alert = sample["input_alert"]
        
        report += f"""### 3.{i} {sample["scenario_name"]}

**Input Alert:**
```json
{{
  "source_ip": "{alert['source_ip']}",
  "anomaly_score": {alert['anomaly_score']},
  "top_features": {json.dumps(alert['top_features'], indent=4)}
}}
```

**RAG Explanation:**

| Field | Value |
|-------|-------|
| **Attack Type** | {exp.get('attack_type', 'N/A')} |
| **MITRE ID** | {exp.get('mitre_id', 'N/A')} (Expected: {sample['expected_mitre']}) |
| **Risk Level** | {exp.get('risk_level', 'N/A')} |
| **Confidence** | {exp.get('confidence', 'N/A')} |

**Explanation:**
> {exp.get('explanation', 'N/A')}

**Mitigation Steps:**
"""
        for step in exp.get('mitigation_steps', []):
            report += f"1. {step}\n"
        
        report += f"""
**Retrieved Context:**
"""
        for ctx in sample['retrieved_context']:
            report += f"- {ctx['source']} (similarity: {ctx['score']})\n"
        
        report += "\n---\n\n"

    # Add test results if available
    report += "## 4. Validation Results\n\n"
    
    if test_results["stress_test"]:
        st = test_results["stress_test"]
        metrics = st.get("metrics", {})
        
        report += f"""### 4.1 Stress Test Results

| Metric | Result | Threshold |
|--------|--------|-----------|
| **Total Tests** | {st.get('total_tests', 'N/A')} | - |
| **Passed** | {st.get('passed', 'N/A')} | - |
| **Failed** | {st.get('failed', 'N/A')} | 0 |
| **Avg Latency** | {metrics.get('avg_latency_sec', 'N/A')} sec | < 5.0 sec |
| **MITRE Accuracy** | {metrics.get('mitre_accuracy_pct', 'N/A')}% | >= 90% |
| **Citation Validity** | {metrics.get('citation_validity_pct', 'N/A')}% | 100% |
| **Overall Status** | {'✓ PASSED' if st.get('all_passed', False) else '⚠ NEEDS REVIEW'} | - |

"""
        # Add individual test details
        if "tests" in st:
            report += "**Individual Test Results:**\n\n"
            for test in st["tests"][:5]:  # Show first 5
                status = "✓" if test.get("passed", False) else "✗"
                report += f"- {status} {test.get('scenario', 'N/A')}: {test.get('output', {}).get('mitre_id', 'N/A')}\n"
            if len(st["tests"]) > 5:
                report += f"- ... and {len(st['tests']) - 5} more tests\n"
            report += "\n"
    else:
        report += "### 4.1 Stress Test Results\n\n*No stress test results available. Run `test_full_pipeline_stress.py` to generate.*\n\n"

    if test_results["edge_cases"]:
        ec = test_results["edge_cases"]
        
        report += f"""### 4.2 Edge Case Test Results

| Edge Case | Status | Notes |
|-----------|--------|-------|
"""
        for result in ec.get("results", []):
            status = "✓ Passed" if result["passed"] else "⚠ Review"
            report += f"| {result['name']} | {status} | {result['notes']} |\n"
        
        report += f"""
**Summary:** {ec.get('passed', 0)}/{ec.get('total', 0)} edge cases handled correctly.

"""
    else:
        report += "### 4.2 Edge Case Test Results\n\n*No edge case results available. Run `test_edge_cases.py` to generate.*\n\n"

    # Architecture section
    report += """---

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
"""

    return report


async def main():
    """Generate the demo report."""
    print("="*70)
    print("GENERATING MODULE 4 DEMO REPORT")
    print("="*70)
    
    reports_dir = Path(__file__).parent.parent / "reports"
    reports_dir.mkdir(exist_ok=True)
    
    print("\n[1/3] Generating sample explanations...")
    sample_explanations = await generate_sample_explanations()
    print(f"    Generated {len(sample_explanations)} sample explanations")
    
    print("\n[2/3] Loading test results...")
    test_results = load_test_results()
    print(f"    Stress test: {'Found' if test_results['stress_test'] else 'Not found'}")
    print(f"    Edge cases: {'Found' if test_results['edge_cases'] else 'Not found'}")
    
    print("\n[3/3] Generating markdown report...")
    report = generate_markdown_report(sample_explanations, test_results)
    
    # Save report
    report_file = reports_dir / "demo_report.md"
    with open(report_file, 'w', encoding='utf-8') as f:
        f.write(report)
    
    print(f"\n✓ Report saved to: {report_file}")
    
    # Also save sample explanations as JSON for reference
    samples_file = reports_dir / "sample_explanations.json"
    with open(samples_file, 'w') as f:
        json.dump(sample_explanations, f, indent=2)
    
    print(f"✓ Sample explanations saved to: {samples_file}")
    
    print("\n" + "="*70)
    print("DEMO REPORT GENERATION COMPLETE")
    print("="*70)
    
    return report_file


if __name__ == "__main__":
    asyncio.run(main())
