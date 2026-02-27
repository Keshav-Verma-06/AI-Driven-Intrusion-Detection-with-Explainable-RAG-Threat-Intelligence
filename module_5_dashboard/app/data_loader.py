"""
Data Loading and Live Alert Simulation for SOC Dashboard

This module provides:
- Historical data loading from Module 2-4 outputs
- Live alert simulation for demo purposes
- Data transformation utilities for visualization
"""

import json
import random
import time
import uuid
from datetime import datetime, timedelta
from pathlib import Path
from typing import Generator, List, Dict, Any, Optional

import numpy as np
import pandas as pd

from config import (
    SAMPLE_EXPLANATIONS_FILE,
    FEATURES_SCALED_FILE,
    FEATURE_NAMES_FILE,
    ANOMALY_THRESHOLDS,
    ATTACK_TYPES,
    SIMULATION_CONFIG
)


def load_sample_explanations() -> List[Dict[str, Any]]:
    """
    Load sample explanations from Module 4's output.
    
    Returns:
        List of alert dictionaries with RAG explanations
    """
    try:
        if SAMPLE_EXPLANATIONS_FILE.exists():
            with open(SAMPLE_EXPLANATIONS_FILE, 'r') as f:
                data = json.load(f)
            return data
    except Exception as e:
        print(f"Warning: Could not load sample explanations: {e}")
    
    # Return mock data if file not available
    return get_mock_alerts()


def load_features_scaled() -> Optional[np.ndarray]:
    """
    Load scaled features from Module 2's output.
    
    Returns:
        NumPy array of scaled features, or None if not available
    """
    try:
        if FEATURES_SCALED_FILE.exists():
            return np.load(FEATURES_SCALED_FILE)
    except Exception as e:
        print(f"Warning: Could not load scaled features: {e}")
    return None


def load_feature_names() -> List[str]:
    """
    Load feature names from Module 2's configuration.
    
    Returns:
        List of feature names
    """
    try:
        if FEATURE_NAMES_FILE.exists():
            with open(FEATURE_NAMES_FILE, 'r') as f:
                data = json.load(f)
            return data.get("features", [])
    except Exception as e:
        print(f"Warning: Could not load feature names: {e}")
    
    # Default feature names
    return [
        "conn_rate", "byte_rate", "port_entropy", "error_ratio",
        "avg_packet_size", "flow_duration_variance", "unique_dest_count",
        "severity_mean", "event_count", "window_duration_sec"
    ]


def get_mock_alerts() -> List[Dict[str, Any]]:
    """
    Generate mock alert data for demonstration.
    
    Returns:
        List of mock alert dictionaries
    """
    return [
        {
            "scenario_name": "Port Scanning Detection",
            "expected_mitre": "T1046",
            "input_alert": {
                "source_ip": "192.168.1.100",
                "anomaly_score": 0.85,
                "top_features": {
                    "port_entropy": 6.2,
                    "unique_dest_ports": 150,
                    "conn_rate": 45.0
                },
                "attack_hypothesis": "Network reconnaissance using port scanning"
            },
            "rag_explanation": {
                "attack_type": "Network Service Discovery (Port Scan)",
                "mitre_id": "T1046",
                "confidence": "MEDIUM",
                "risk_level": "MEDIUM-HIGH",
                "explanation": "High port entropy and connection patterns suggest reconnaissance activity. The source IP appears to be scanning for open services, which is a common precursor to exploitation attempts.",
                "mitigation_steps": [
                    "Block source IP at firewall",
                    "Review exposed services and close unnecessary ports",
                    "Enable rate limiting for connection attempts"
                ],
                "cited_sources": ["MITRE ATT&CK T1046", "SOC Playbook: Port Scan Response"]
            }
        },
        {
            "scenario_name": "DDoS Attack Detection",
            "expected_mitre": "T1498",
            "input_alert": {
                "source_ip": "10.0.0.50",
                "anomaly_score": 0.92,
                "top_features": {
                    "conn_rate": 5000.0,
                    "bytes_in": 15000000,
                    "packets_in": 100000
                },
                "attack_hypothesis": "Volumetric DDoS attack"
            },
            "rag_explanation": {
                "attack_type": "Network Denial of Service (DDoS)",
                "mitre_id": "T1498",
                "confidence": "HIGH",
                "risk_level": "CRITICAL",
                "explanation": "Extremely high connection rate and inbound traffic volume indicate a volumetric DDoS attack. Immediate action required to prevent service disruption.",
                "mitigation_steps": [
                    "Activate DDoS mitigation service",
                    "Rate limit incoming connections",
                    "Contact upstream provider for traffic scrubbing",
                    "Enable geo-blocking if attack origin is identifiable"
                ],
                "cited_sources": ["MITRE ATT&CK T1498", "SOC Playbook: DDoS Mitigation"]
            }
        },
        {
            "scenario_name": "Brute Force Login Attempt",
            "expected_mitre": "T1110",
            "input_alert": {
                "source_ip": "172.16.0.25",
                "anomaly_score": 0.78,
                "top_features": {
                    "failed_auth": 250,
                    "auth_attempts": 300,
                    "session_duration": 0.5
                },
                "attack_hypothesis": "Credential brute force attack"
            },
            "rag_explanation": {
                "attack_type": "Brute Force Attack",
                "mitre_id": "T1110",
                "confidence": "HIGH",
                "risk_level": "HIGH",
                "explanation": "High number of failed authentication attempts from a single source indicates credential brute forcing. The attacker is attempting to guess passwords systematically.",
                "mitigation_steps": [
                    "Implement account lockout after 5 failed attempts",
                    "Block source IP temporarily",
                    "Enable MFA for affected accounts",
                    "Review and rotate exposed credentials"
                ],
                "cited_sources": ["MITRE ATT&CK T1110", "SOC Playbook: Brute Force Lockout"]
            }
        },
        {
            "scenario_name": "Data Exfiltration Detection",
            "expected_mitre": "T1048",
            "input_alert": {
                "source_ip": "192.168.50.200",
                "anomaly_score": 0.88,
                "top_features": {
                    "bytes_out": 50000000,
                    "dns_queries": 500,
                    "unique_ext_dests": 25
                },
                "attack_hypothesis": "Potential data exfiltration"
            },
            "rag_explanation": {
                "attack_type": "Data Exfiltration",
                "mitre_id": "T1048",
                "confidence": "MEDIUM",
                "risk_level": "CRITICAL",
                "explanation": "Unusual outbound data transfer volume combined with high DNS query count suggests data exfiltration, possibly through DNS tunneling or direct transfer to external servers.",
                "mitigation_steps": [
                    "Isolate affected host immediately",
                    "Block outbound connections to identified destinations",
                    "Analyze DNS logs for tunneling patterns",
                    "Initiate incident response procedures",
                    "Preserve forensic evidence"
                ],
                "cited_sources": ["MITRE ATT&CK T1048", "NIST SP 800-61 Incident Handling"]
            }
        }
    ]


def transform_to_alert_format(raw_data: Dict[str, Any], alert_id: Optional[str] = None) -> Dict[str, Any]:
    """
    Transform raw explanation data into dashboard alert format.
    
    Args:
        raw_data: Raw data from sample_explanations.json
        alert_id: Optional alert ID (generated if not provided)
        
    Returns:
        Formatted alert dictionary for dashboard display
    """
    input_alert = raw_data.get("input_alert", {})
    rag_explanation = raw_data.get("rag_explanation", {})
    
    # Determine risk level
    score = input_alert.get("anomaly_score", 0.5)
    if score >= ANOMALY_THRESHOLDS["CRITICAL"]:
        risk = "CRITICAL"
    elif score >= ANOMALY_THRESHOLDS["HIGH"]:
        risk = "HIGH"
    elif score >= ANOMALY_THRESHOLDS["MEDIUM"]:
        risk = "MEDIUM"
    else:
        risk = "LOW"
    
    return {
        "id": alert_id or str(uuid.uuid4())[:8],
        "timestamp": datetime.now().isoformat(),
        "source_ip": input_alert.get("source_ip", "Unknown"),
        "score": score,
        "attack_type": rag_explanation.get("attack_type", raw_data.get("scenario_name", "Unknown")),
        "mitre_id": rag_explanation.get("mitre_id", raw_data.get("expected_mitre", "N/A")),
        "risk": risk,
        "confidence": rag_explanation.get("confidence", "MEDIUM"),
        "explanation": rag_explanation.get("explanation", "No explanation available."),
        "mitigation": rag_explanation.get("mitigation_steps", []),
        "top_features": input_alert.get("top_features", {}),
        "cited_sources": rag_explanation.get("cited_sources", []),
        "status": "Pending"
    }


def load_historical_alerts() -> pd.DataFrame:
    """
    Load and transform historical alerts for the dashboard.
    
    Returns:
        DataFrame of historical alerts
    """
    raw_data = load_sample_explanations()
    alerts = []
    
    # Create historical timestamps spread over the last 24 hours
    now = datetime.now()
    for i, data in enumerate(raw_data):
        alert = transform_to_alert_format(data, f"HIST-{i+1:04d}")
        # Spread alerts over the last 24 hours
        hours_ago = random.randint(0, 23)
        minutes_ago = random.randint(0, 59)
        alert["timestamp"] = (now - timedelta(hours=hours_ago, minutes=minutes_ago)).isoformat()
        alerts.append(alert)
    
    # Add some additional generated alerts for a richer demo
    attack_scenarios = list(raw_data)
    for i in range(10):
        scenario = random.choice(attack_scenarios)
        alert = transform_to_alert_format(scenario, f"GEN-{i+1:04d}")
        # Randomize some values
        alert["score"] = round(random.uniform(0.5, 0.98), 2)
        alert["source_ip"] = f"192.168.{random.randint(1, 255)}.{random.randint(1, 255)}"
        hours_ago = random.randint(0, 23)
        minutes_ago = random.randint(0, 59)
        alert["timestamp"] = (now - timedelta(hours=hours_ago, minutes=minutes_ago)).isoformat()
        
        # Update risk based on new score
        if alert["score"] >= ANOMALY_THRESHOLDS["CRITICAL"]:
            alert["risk"] = "CRITICAL"
        elif alert["score"] >= ANOMALY_THRESHOLDS["HIGH"]:
            alert["risk"] = "HIGH"
        elif alert["score"] >= ANOMALY_THRESHOLDS["MEDIUM"]:
            alert["risk"] = "MEDIUM"
        else:
            alert["risk"] = "LOW"
            
        alerts.append(alert)
    
    df = pd.DataFrame(alerts)
    df["timestamp"] = pd.to_datetime(df["timestamp"])
    df = df.sort_values("timestamp", ascending=False).reset_index(drop=True)
    
    return df


def simulate_live_alerts() -> Generator[Dict[str, Any], None, None]:
    """
    Generator that simulates live alerts coming from the detection pipeline.
    Yields new alert objects every 3-5 seconds.
    
    Yields:
        Alert dictionaries mimicking Module 3+4 pipeline output
    """
    raw_data = load_sample_explanations()
    if not raw_data:
        raw_data = get_mock_alerts()
    
    alert_counter = 0
    
    while True:
        # Select random scenario
        scenario = random.choice(raw_data)
        alert_counter += 1
        
        # Create alert with variations
        alert = transform_to_alert_format(scenario, f"LIVE-{alert_counter:04d}")
        
        # Add some randomization for realistic demo
        base_score = scenario.get("input_alert", {}).get("anomaly_score", 0.75)
        alert["score"] = round(min(0.99, max(0.5, base_score + random.uniform(-0.1, 0.1))), 2)
        alert["source_ip"] = f"10.0.{random.randint(0, 255)}.{random.randint(1, 254)}"
        alert["timestamp"] = datetime.now().isoformat()
        
        # Update risk based on score
        if alert["score"] >= ANOMALY_THRESHOLDS["CRITICAL"]:
            alert["risk"] = "CRITICAL"
        elif alert["score"] >= ANOMALY_THRESHOLDS["HIGH"]:
            alert["risk"] = "HIGH"
        elif alert["score"] >= ANOMALY_THRESHOLDS["MEDIUM"]:
            alert["risk"] = "MEDIUM"
        else:
            alert["risk"] = "LOW"
        
        yield alert
        
        # Wait before generating next alert
        delay = random.uniform(
            SIMULATION_CONFIG["min_delay_seconds"],
            SIMULATION_CONFIG["max_delay_seconds"]
        )
        time.sleep(delay)


def get_alerts_per_hour(df: pd.DataFrame) -> pd.DataFrame:
    """
    Aggregate alerts by hour for timeline visualization.
    
    Args:
        df: DataFrame of alerts
        
    Returns:
        DataFrame with hourly alert counts by attack type
    """
    if df.empty:
        return pd.DataFrame()
    
    df = df.copy()
    df["hour"] = df["timestamp"].dt.floor("h")
    
    hourly = df.groupby(["hour", "attack_type"]).size().reset_index(name="count")
    
    return hourly


def get_risk_distribution(df: pd.DataFrame) -> Dict[str, int]:
    """
    Calculate distribution of alerts by risk level.
    
    Args:
        df: DataFrame of alerts
        
    Returns:
        Dictionary mapping risk levels to counts
    """
    if df.empty:
        return {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    
    return df["risk"].value_counts().to_dict()


def get_attack_type_distribution(df: pd.DataFrame) -> Dict[str, int]:
    """
    Calculate distribution of alerts by attack type.
    
    Args:
        df: DataFrame of alerts
        
    Returns:
        Dictionary mapping attack types to counts
    """
    if df.empty:
        return {}
    
    return df["attack_type"].value_counts().to_dict()


def check_backend_health() -> Dict[str, Any]:
    """
    Check health status of backend services.
    
    Returns:
        Dictionary with service health status
    """
    import requests
    from config import RAG_API_BASE
    
    status = {
        "rag_api": False,
        "message": "Unknown",
        "latency_ms": None
    }
    
    try:
        start = time.time()
        response = requests.get(f"{RAG_API_BASE}/health", timeout=10)
        latency = (time.time() - start) * 1000
        
        if response.status_code == 200:
            status["rag_api"] = True
            status["message"] = "Healthy"
            status["latency_ms"] = round(latency, 1)
        else:
            status["message"] = f"Unhealthy (Status: {response.status_code})"
    except requests.exceptions.ConnectionError:
        status["message"] = "Connection Failed"
    except requests.exceptions.Timeout:
        status["message"] = "Request Timeout"
    except Exception as e:
        status["message"] = str(e)
    
    return status


if __name__ == "__main__":
    # Test data loading
    print("Testing data loader...")
    
    alerts = load_historical_alerts()
    print(f"Loaded {len(alerts)} historical alerts")
    print(alerts.head())
    
    print("\nRisk distribution:", get_risk_distribution(alerts))
    print("Attack types:", get_attack_type_distribution(alerts))
