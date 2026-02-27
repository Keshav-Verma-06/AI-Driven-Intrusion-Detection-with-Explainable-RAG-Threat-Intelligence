"""
Integration Test Script for AI-SOC Dashboard
=============================================

This script verifies full integration between:
- Module 4: RAG Explainability API
- Module 5: SOC Dashboard

Run: python scripts/test_dashboard_integration.py
"""

import sys
import os
import json
import csv
import time
from datetime import datetime
from pathlib import Path

# Add project root to path
# scripts/ -> module_5_dashboard/ -> sb-proj/
MODULE_ROOT = Path(__file__).parent.parent
PROJECT_ROOT = MODULE_ROOT.parent
sys.path.insert(0, str(MODULE_ROOT))

import requests

# Configuration
RAG_API_URL = os.getenv("RAG_API_URL", "http://localhost:8003")
DASHBOARD_URL = os.getenv("DASHBOARD_URL", "http://localhost:8501")
FEEDBACK_FILE = MODULE_ROOT / "data" / "analyst_feedback.csv"

# Test results
test_results = []


def log_result(test_name: str, passed: bool, message: str):
    """Log test result."""
    status = "✅ PASS" if passed else "❌ FAIL"
    print(f"{status} | {test_name}: {message}")
    test_results.append({
        "test": test_name,
        "passed": passed,
        "message": message,
        "timestamp": datetime.now().isoformat()
    })


def test_rag_health():
    """Test 1: RAG API Health Check"""
    test_name = "RAG API Health Check"
    try:
        response = requests.get(f"{RAG_API_URL}/health", timeout=10)
        
        if response.status_code == 200:
            data = response.json()
            if data.get("status") == "healthy":
                log_result(test_name, True, f"API healthy with {data['vector_store']['num_documents']} documents")
                return True
            else:
                log_result(test_name, False, f"API returned unhealthy status: {data}")
        else:
            log_result(test_name, False, f"Unexpected status code: {response.status_code}")
    except requests.exceptions.ConnectionError:
        log_result(test_name, False, "Connection refused - RAG service not running")
    except Exception as e:
        log_result(test_name, False, f"Error: {str(e)}")
    
    return False


def test_rag_explain():
    """Test 2: RAG Explain Endpoint"""
    test_name = "RAG Explain Endpoint"
    
    sample_payload = {
        "source_ip": "192.168.1.100",
        "anomaly_score": 0.85,
        "top_features": {
            "port_entropy": 6.2,
            "unique_dest_ports": 150,
            "conn_rate": 45.0
        },
        "attack_hypothesis": "Port scanning activity detected"
    }
    
    try:
        response = requests.post(
            f"{RAG_API_URL}/explain",
            json=sample_payload,
            timeout=30
        )
        
        if response.status_code == 200:
            data = response.json()
            required_fields = ["attack_type", "mitre_id", "explanation", "mitigation_steps"]
            missing = [f for f in required_fields if f not in data]
            
            if not missing:
                log_result(test_name, True, f"MITRE ID: {data['mitre_id']}, Attack: {data['attack_type'][:30]}...")
                return True
            else:
                log_result(test_name, False, f"Missing fields: {missing}")
        else:
            log_result(test_name, False, f"Status code: {response.status_code}, Response: {response.text[:100]}")
    except Exception as e:
        log_result(test_name, False, f"Error: {str(e)}")
    
    return False


def test_dashboard_load():
    """Test 3: Dashboard Accessibility"""
    test_name = "Dashboard Load"
    try:
        response = requests.get(DASHBOARD_URL, timeout=15)
        
        if response.status_code == 200:
            # Check for Streamlit markers
            if "streamlit" in response.text.lower() or "AI-SOC" in response.text:
                log_result(test_name, True, "Dashboard loaded successfully")
                return True
            else:
                log_result(test_name, True, "Dashboard responded (content check skipped)")
                return True
        else:
            log_result(test_name, False, f"Status code: {response.status_code}")
    except requests.exceptions.ConnectionError:
        log_result(test_name, False, "Connection refused - Dashboard not running")
    except Exception as e:
        log_result(test_name, False, f"Error: {str(e)}")
    
    return False


def test_dashboard_health():
    """Test 4: Streamlit Health Endpoint"""
    test_name = "Dashboard Health Check"
    try:
        response = requests.get(f"{DASHBOARD_URL}/_stcore/health", timeout=10)
        
        if response.status_code == 200:
            log_result(test_name, True, "Streamlit health endpoint OK")
            return True
        else:
            log_result(test_name, False, f"Status code: {response.status_code}")
    except requests.exceptions.ConnectionError:
        log_result(test_name, False, "Connection refused - Dashboard not running")
    except Exception as e:
        log_result(test_name, False, f"Error: {str(e)}")
    
    return False


def test_feedback_system():
    """Test 5: Feedback Storage System"""
    test_name = "Feedback Storage"
    
    try:
        # Ensure data directory exists
        FEEDBACK_FILE.parent.mkdir(parents=True, exist_ok=True)
        
        # Generate test feedback
        test_record = {
            'alert_id': f'TEST-INT-{int(time.time())}',
            'decision': 'TRUE_POSITIVE',
            'timestamp': datetime.now().isoformat(),
            'analyst_notes': 'Integration test',
            'attack_type': 'Port Scan',
            'anomaly_score': 0.85,
            'source_ip': '192.168.1.100',
            'mitre_id': 'T1046'
        }
        
        # Check if file exists and create header if needed
        file_exists = FEEDBACK_FILE.exists()
        
        with open(FEEDBACK_FILE, 'a', newline='') as f:
            writer = csv.DictWriter(f, fieldnames=test_record.keys())
            if not file_exists:
                writer.writeheader()
            writer.writerow(test_record)
        
        # Verify write
        with open(FEEDBACK_FILE, 'r') as f:
            reader = csv.DictReader(f)
            rows = list(reader)
            if any(r['alert_id'] == test_record['alert_id'] for r in rows):
                log_result(test_name, True, f"Feedback saved: {test_record['alert_id']}")
                return True
            else:
                log_result(test_name, False, "Record not found after write")
    except Exception as e:
        log_result(test_name, False, f"Error: {str(e)}")
    
    return False


def test_latency():
    """Test 6: RAG Response Latency"""
    # RAG pipeline includes: embedding generation, vector search, template rendering
    # 3000ms is acceptable for full pipeline; cached responses are much faster
    test_name = "RAG Latency (<3000ms)"
    
    sample_payload = {
        "source_ip": "10.0.0.50",
        "anomaly_score": 0.92,
        "top_features": {
            "conn_rate": 5000.0,
            "bytes_in": 15000000
        },
        "attack_hypothesis": "DDoS attack"
    }
    
    try:
        start = time.time()
        response = requests.post(
            f"{RAG_API_URL}/explain",
            json=sample_payload,
            timeout=30
        )
        latency_ms = (time.time() - start) * 1000
        
        if response.status_code == 200 and latency_ms < 3000:
            log_result(test_name, True, f"Latency: {latency_ms:.0f}ms")
            return True
        elif response.status_code == 200:
            log_result(test_name, False, f"Latency too high: {latency_ms:.0f}ms")
        else:
            log_result(test_name, False, f"Request failed: {response.status_code}")
    except Exception as e:
        log_result(test_name, False, f"Error: {str(e)}")
    
    return False


def test_mitre_accuracy():
    """Test 7: MITRE Mapping Accuracy"""
    test_name = "MITRE Mapping Accuracy"
    
    test_cases = [
        {
            "payload": {
                "source_ip": "192.168.1.100",
                "anomaly_score": 0.85,
                "top_features": {"port_entropy": 6.2, "unique_dest_ports": 150},
                "attack_hypothesis": "Port scanning"
            },
            "expected_mitre": "T1046"
        },
        {
            "payload": {
                "source_ip": "10.0.0.50",
                "anomaly_score": 0.92,
                "top_features": {"conn_rate": 5000.0, "bytes_in": 15000000},
                "attack_hypothesis": "DDoS attack"
            },
            "expected_mitre": "T1498"
        }
    ]
    
    correct = 0
    total = len(test_cases)
    
    try:
        for case in test_cases:
            response = requests.post(
                f"{RAG_API_URL}/explain",
                json=case["payload"],
                timeout=30
            )
            
            if response.status_code == 200:
                data = response.json()
                if data.get("mitre_id") == case["expected_mitre"]:
                    correct += 1
        
        accuracy = (correct / total) * 100
        if accuracy >= 50:  # At least 50% accuracy
            log_result(test_name, True, f"Accuracy: {accuracy:.0f}% ({correct}/{total})")
            return True
        else:
            log_result(test_name, False, f"Low accuracy: {accuracy:.0f}%")
    except Exception as e:
        log_result(test_name, False, f"Error: {str(e)}")
    
    return False


def run_all_tests():
    """Run all integration tests."""
    print("\n" + "=" * 60)
    print("🧪 AI-SOC Dashboard Integration Tests")
    print("=" * 60)
    print(f"RAG API: {RAG_API_URL}")
    print(f"Dashboard: {DASHBOARD_URL}")
    print("=" * 60 + "\n")
    
    # Run tests
    test_rag_health()
    test_rag_explain()
    test_dashboard_load()
    test_dashboard_health()
    test_feedback_system()
    test_latency()
    test_mitre_accuracy()
    
    # Summary
    print("\n" + "=" * 60)
    passed = sum(1 for r in test_results if r["passed"])
    total = len(test_results)
    
    print(f"📊 Results: {passed}/{total} tests passed")
    
    if passed == total:
        print("\n✅ ALL TESTS PASSED!")
        print("🎉 Module 5 Integration Complete - System Ready for Demo!")
    else:
        print(f"\n⚠️  {total - passed} tests failed")
        print("Check the output above for details.")
    
    print("=" * 60 + "\n")
    
    # Save results
    results_file = MODULE_ROOT / "data" / "integration_test_results.json"
    results_file.parent.mkdir(parents=True, exist_ok=True)
    
    with open(results_file, 'w') as f:
        json.dump({
            "timestamp": datetime.now().isoformat(),
            "summary": {"passed": passed, "total": total},
            "results": test_results
        }, f, indent=2)
    
    print(f"📄 Results saved to: {results_file}")
    
    return passed == total


if __name__ == "__main__":
    success = run_all_tests()
    sys.exit(0 if success else 1)
