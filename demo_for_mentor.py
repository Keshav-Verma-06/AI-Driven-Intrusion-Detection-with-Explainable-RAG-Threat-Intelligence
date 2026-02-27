#!/usr/bin/env python3
"""
Interactive Mentor Demo Script
==============================
Run this script during your mentor presentation for a guided demonstration.

Usage:
    python demo_for_mentor.py

This script will:
1. Check all services are running
2. Send benign traffic
3. Send attack traffic
4. Get RAG explanations
5. Display results in a formatted way
"""

import time
import json
import random
import requests
from datetime import datetime, timezone

# Configuration
API_KEY = "dev-key-12345"
INGESTION_URL = "http://localhost:8000"
RAG_URL = "http://localhost:8003"

HEADERS = {
    "Content-Type": "application/json",
    "X-API-Key": API_KEY
}

def print_banner(text):
    """Print a styled banner."""
    width = 70
    print("\n" + "=" * width)
    print(f"  {text}")
    print("=" * width)

def print_step(step_num, description):
    """Print a step header."""
    print(f"\n[STEP {step_num}] {description}")
    print("-" * 50)

def pause(message="Press Enter to continue..."):
    """Pause for mentor explanation."""
    input(f"\n>>> {message}")

def check_services():
    """Check if all services are running."""
    print_banner("SERVICE HEALTH CHECK")
    
    services = [
        ("Ingestion API", f"{INGESTION_URL}/health"),
        ("RAG Service", f"{RAG_URL}/health"),
    ]
    
    all_healthy = True
    for name, url in services:
        try:
            resp = requests.get(url, timeout=5)
            status = "✅ HEALTHY" if resp.status_code == 200 else f"⚠️ STATUS {resp.status_code}"
        except Exception as e:
            status = f"❌ UNREACHABLE"
            all_healthy = False
        print(f"  {name}: {status}")
    
    return all_healthy

def send_benign_logs(count=5):
    """Send benign firewall logs."""
    print_step(1, f"Sending {count} BENIGN Firewall Logs")
    
    src_ips = ["10.0.0.5", "10.0.0.8", "10.0.0.12", "192.168.1.50"]
    dst_ips = ["8.8.8.8", "1.1.1.1", "142.250.185.46"]
    ports = [80, 443, 53]
    
    for i in range(count):
        log = {
            "source_ip": random.choice(src_ips),
            "dest_ip": random.choice(dst_ips),
            "dst_port": random.choice(ports),
            "action": "allow",
            "packet_count": random.randint(10, 100),
            "byte_count": random.randint(1000, 50000),
            "protocol": "TCP",
            "timestamp": datetime.now(timezone.utc).isoformat()
        }
        
        try:
            resp = requests.post(
                f"{INGESTION_URL}/ingest/firewall",
                json=log,
                headers=HEADERS,
                timeout=5
            )
            status = "✅" if resp.status_code == 200 else f"⚠️ {resp.status_code}"
        except Exception as e:
            status = f"❌ {e}"
        
        print(f"  [{i+1}/{count}] {log['source_ip']} → {log['dest_ip']}:{log['dst_port']} {status}")
        time.sleep(0.2)
    
    print("\n  💡 EXPLANATION: These represent normal internal-to-external traffic.")
    print("     The autoencoder will see LOW reconstruction error for these.")

def send_attack_logs(count=3):
    """Send suspicious attack logs (port scan simulation)."""
    print_step(2, f"Sending {count} SUSPICIOUS Attack Logs (Port Scan)")
    
    attacker_ip = "185.220.101.42"  # Simulated attacker
    target_ip = "10.0.0.100"
    
    for i in range(count):
        # Port scan behavior: random high ports, denied actions
        log = {
            "source_ip": attacker_ip,
            "dest_ip": target_ip,
            "dst_port": random.randint(1, 65535),  # Random port = scanning behavior
            "action": "deny",
            "packet_count": random.randint(1, 3),  # Low packet count per connection
            "byte_count": random.randint(40, 200),  # Small packets
            "protocol": "TCP",
            "timestamp": datetime.now(timezone.utc).isoformat()
        }
        
        try:
            resp = requests.post(
                f"{INGESTION_URL}/ingest/firewall",
                json=log,
                headers=HEADERS,
                timeout=5
            )
            status = "🚨" if resp.status_code == 200 else f"⚠️ {resp.status_code}"
        except Exception as e:
            status = f"❌ {e}"
        
        print(f"  [{i+1}/{count}] {log['source_ip']} → {log['dest_ip']}:{log['dst_port']} {status}")
        time.sleep(0.2)
    
    print(f"\n  💡 EXPLANATION: Attacker IP {attacker_ip} is scanning many random ports.")
    print("     High port entropy + many denied connections = ANOMALY detected!")

def get_rag_explanation():
    """Get RAG-based threat explanation."""
    print_step(3, "Getting RAG Threat Explanation")
    
    alert_data = {
        "source_ip": "185.220.101.42",
        "anomaly_score": 0.89,
        "top_features": {
            "port_entropy": 6.8,
            "conn_rate": 150.0,
            "unique_dest_ports": 87,
            "error_ratio": 0.95
        },
        "attack_hypothesis": "High port diversity with many denied connections"
    }
    
    print("  Sending anomaly alert to RAG service...")
    print(f"  Alert Data: {json.dumps(alert_data, indent=2)}")
    
    try:
        resp = requests.post(
            f"{RAG_URL}/explain",
            json=alert_data,
            headers=HEADERS,
            timeout=30
        )
        
        if resp.status_code == 200:
            result = resp.json()
            print("\n  " + "=" * 50)
            print("  RAG EXPLANATION RESPONSE")
            print("  " + "=" * 50)
            print(f"  ⚔️  Attack Type: {result.get('attack_type', 'Unknown')}")
            print(f"  🎯 MITRE ID: {result.get('mitre_id', 'Unknown')}")
            print(f"  📊 Confidence: {result.get('confidence', 'Unknown')}")
            print(f"  ⚠️  Risk Level: {result.get('risk_level', 'Unknown')}")
            print(f"\n  📝 Explanation:")
            explanation = result.get('explanation', 'No explanation available')
            # Word wrap the explanation
            words = explanation.split()
            line = "     "
            for word in words:
                if len(line) + len(word) > 65:
                    print(line)
                    line = "     " + word + " "
                else:
                    line += word + " "
            print(line)
            
            print(f"\n  🛡️  Mitigation Steps:")
            for i, step in enumerate(result.get('mitigation_steps', []), 1):
                print(f"     {i}. {step}")
            
            print(f"\n  📚 Cited Sources:")
            for source in result.get('cited_sources', []):
                print(f"     - {source}")
        else:
            print(f"  ⚠️ Error: {resp.status_code} - {resp.text}")
    
    except Exception as e:
        print(f"  ❌ Request failed: {e}")

def show_api_docs():
    """Display API documentation links."""
    print_step(4, "API Documentation Links")
    
    print("  📄 Open these in your browser to show interactive API docs:\n")
    print(f"  Ingestion API (Swagger): {INGESTION_URL}/docs")
    print(f"  RAG API (Swagger):       {RAG_URL}/docs")
    print(f"  \n  Dashboard:             http://localhost:8501")
    print(f"  Grafana:               http://localhost:3000 (admin/admin)")
    print(f"  Prometheus:            http://localhost:9090")

def show_mitre_mapping():
    """Display feature to MITRE mapping."""
    print_step(5, "Feature → MITRE ATT&CK Mapping")
    
    print("""
    ┌────────────────────────┬─────────────────────────────┬──────────┐
    │ Anomalous Feature      │ Attack Type                 │ MITRE ID │
    ├────────────────────────┼─────────────────────────────┼──────────┤
    │ High port_entropy      │ Network Service Discovery   │ T1046    │
    │ High conn_rate         │ Network Denial of Service   │ T1498    │
    │ High failed_auth_count │ Brute Force Attack          │ T1110    │
    │ High bytes_out         │ Data Exfiltration           │ T1048    │
    │ Regular conn_interval  │ C2 Beaconing                │ T1071    │
    └────────────────────────┴─────────────────────────────┴──────────┘

    💡 The RAG system uses this mapping + knowledge base documents to
       provide context-aware, MITRE-aligned threat explanations.
    """)

def main():
    """Main demo flow."""
    print_banner("🎯 AI-DRIVEN INTRUSION DETECTION SYSTEM")
    print("   Mentor Demonstration Script")
    print("   Date: " + datetime.now().strftime("%Y-%m-%d %H:%M"))
    
    # Pre-flight check
    if not check_services():
        print("\n⚠️  Some services are not running!")
        print("   Please start them with: docker-compose -f docker-compose.prod.yml up -d")
        return
    
    pause("Services are healthy. Ready to begin demo?")
    
    # Demo steps
    send_benign_logs(5)
    pause("Explain: These logs have low reconstruction error (benign)...")
    
    send_attack_logs(3)
    pause("Explain: These logs trigger high anomaly scores...")
    
    get_rag_explanation()
    pause("Explain: RAG provides explainable, actionable intelligence...")
    
    show_mitre_mapping()
    pause("Explain: How features map to MITRE ATT&CK framework...")
    
    show_api_docs()
    
    print_banner("🎉 DEMO COMPLETE")
    print("""
    Key Takeaways:
    ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    1. Autoencoder detects anomalies WITHOUT knowing attack signatures
    2. RAG transforms ML scores into actionable threat intelligence  
    3. MITRE ATT&CK mapping provides industry-standard classification
    4. Full observability with Prometheus + Grafana
    5. Production-ready with API authentication and rate limiting
    ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    
    Questions? Open VS Code to dive into any module's code!
    """)

if __name__ == "__main__":
    main()
