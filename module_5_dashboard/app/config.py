"""
Configuration settings for Module 5: SOC Dashboard
"""
import os
from pathlib import Path

# Base paths
BASE_DIR = Path(__file__).parent.parent
PROJECT_ROOT = BASE_DIR.parent

# Data paths
DATA_DIR = BASE_DIR / "data"
REPORTS_DIR = PROJECT_ROOT / "module_4_rag_explainability" / "reports"
FEATURES_DIR = PROJECT_ROOT / "module_2_feature_engineering" / "data"

# Sample data files
SAMPLE_EXPLANATIONS_FILE = REPORTS_DIR / "sample_explanations.json"
FEATURES_SCALED_FILE = FEATURES_DIR / "features_scaled.npy"
FEATURE_NAMES_FILE = FEATURES_DIR / "feature_names.json"

# Feedback storage
FEEDBACK_FILE = DATA_DIR / "analyst_feedback.csv"

# Backend API endpoints (Module 4)
# Default to localhost:8003 for local development
# In Docker, set RAG_API_URL=http://rag-service:8003
RAG_API_BASE = os.getenv("RAG_API_URL", "http://localhost:8003")
RAG_EXPLAIN_ENDPOINT = f"{RAG_API_BASE}/explain"
RAG_HEALTH_ENDPOINT = f"{RAG_API_BASE}/health"

# Anomaly detection thresholds
ANOMALY_THRESHOLDS = {
    "LOW": 0.5,
    "MEDIUM": 0.7,
    "HIGH": 0.85,
    "CRITICAL": 0.95
}

# Risk level colors
RISK_COLORS = {
    "LOW": "#28a745",       # Green
    "MEDIUM": "#ffc107",    # Yellow
    "HIGH": "#fd7e14",      # Orange
    "CRITICAL": "#dc3545"   # Red
}

# Attack type icons and colors
ATTACK_TYPES = {
    "Port Scan": {"icon": "🔍", "color": "#fd7e14", "mitre": "T1046"},
    "DDoS": {"icon": "💥", "color": "#dc3545", "mitre": "T1498"},
    "Brute Force": {"icon": "🔐", "color": "#e83e8c", "mitre": "T1110"},
    "Data Exfiltration": {"icon": "📤", "color": "#6f42c1", "mitre": "T1048"},
    "Network Service Discovery": {"icon": "🌐", "color": "#17a2b8", "mitre": "T1046"},
    "C2 Communication": {"icon": "📡", "color": "#343a40", "mitre": "T1071"}
}

# Feature explanations (tooltips for beginners)
FEATURE_TOOLTIPS = {
    "conn_rate": "Connection Rate: Number of network connections per second. High values may indicate scanning or flooding.",
    "byte_rate": "Byte Rate: Data transfer speed in bytes/second. Unusually high values could indicate data exfiltration.",
    "port_entropy": "Port Entropy: Measures diversity of ports touched. High values (>5.0) suggest network scanning.",
    "error_ratio": "Error Ratio: Percentage of failed connections. High ratios may indicate probing attempts.",
    "avg_packet_size": "Average Packet Size: Mean size of network packets. Very small or large sizes can be suspicious.",
    "flow_duration_variance": "Flow Duration Variance: How much connection durations vary. High variance can indicate automated tools.",
    "unique_dest_count": "Unique Destinations: Number of different IPs contacted. High counts may indicate scanning or C2.",
    "severity_mean": "Severity Mean: Average severity score of events in the window. Higher means more critical events.",
    "event_count": "Event Count: Total number of security events. Spikes indicate increased activity.",
    "window_duration_sec": "Window Duration: Time span of the analysis window in seconds.",
    "failed_auth": "Failed Authentications: Number of failed login attempts. High values indicate brute force attacks.",
    "auth_attempts": "Authentication Attempts: Total login attempts. Compare with failed_auth for attack detection.",
    "bytes_out": "Outbound Bytes: Data sent out of the network. Large values may indicate exfiltration.",
    "dns_queries": "DNS Queries: Number of DNS lookups. Excessive queries can indicate tunneling or C2.",
    "unique_ext_dests": "Unique External Destinations: Different external IPs contacted. High counts are suspicious.",
    "packets_in": "Inbound Packets: Network packets received. Very high values indicate DDoS attacks.",
    "bytes_in": "Inbound Bytes: Data received. Very high values indicate volumetric attacks.",
    "unique_dest_ports": "Unique Destination Ports: Number of different ports contacted. High values indicate port scanning."
}

# Dashboard settings
DASHBOARD_CONFIG = {
    "page_title": "🛡️ AI-SOC Dashboard",
    "page_icon": "🛡️",
    "layout": "wide",
    "initial_sidebar_state": "expanded",
    "refresh_interval_seconds": 5
}

# Alert simulation settings
SIMULATION_CONFIG = {
    "min_delay_seconds": 3,
    "max_delay_seconds": 5,
    "batch_size": 1
}
