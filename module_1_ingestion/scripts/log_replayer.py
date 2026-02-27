#!/usr/bin/env python3
"""
Log Replayer Script for Module 1 Data Ingestion Layer.

This sophisticated simulator reads CSV files (e.g., CICIDS2017 format) and
replays them as realistic traffic to the FastAPI ingestion endpoints.

Features:
- Async HTTP requests for high throughput
- Configurable replay rate (logs/second)
- CSV column mapping for different formats
- Fallback synthetic data generation
- Progress tracking and statistics

Why This Approach:
- Realistic testing requires production-like traffic patterns
- CICIDS2017 provides labeled attack data for supervised validation
- Rate limiting simulates real-world burst patterns
- Async requests avoid bottlenecking on network latency

Usage:
    python log_replayer.py --file data/sample_firewall.csv --rate 50
    python log_replayer.py --synthetic --count 1000 --rate 100
"""

import argparse
import asyncio
import csv
import logging
import random
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional

import httpx

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)-8s | %(message)s"
)
logger = logging.getLogger(__name__)


@dataclass
class ReplayStats:
    """Statistics for replay session."""
    total_sent: int = 0
    successful: int = 0
    failed: int = 0
    start_time: float = 0.0
    
    def report(self) -> str:
        """Generate statistics report."""
        duration = time.time() - self.start_time
        rate = self.total_sent / duration if duration > 0 else 0
        success_rate = (self.successful / self.total_sent * 100) if self.total_sent > 0 else 0
        return (
            f"Replay Complete:\n"
            f"  Total Sent: {self.total_sent}\n"
            f"  Successful: {self.successful} ({success_rate:.1f}%)\n"
            f"  Failed: {self.failed}\n"
            f"  Duration: {duration:.2f}s\n"
            f"  Avg Rate: {rate:.1f} logs/sec"
        )


# =============================================================================
# Column mappings for CICIDS2017/2018 and similar datasets
# =============================================================================
# CICIDS2018 Kaggle dataset uses these exact column names (with spaces)
CICIDS2018_COLUMN_MAP = {
    # Network identifiers
    "src_ip": ["Src IP", "Source IP", "src_ip", "source_ip", "SrcIP"],
    "dst_ip": ["Dst IP", "Destination IP", "dst_ip", "dest_ip", "DstIP"],
    "src_port": ["Src Port", "Source Port", "src_port"],
    "dst_port": ["Dst Port", "Destination Port", "dst_port", "port"],
    "protocol": ["Protocol", "protocol", "proto"],
    
    # Flow metrics
    "flow_duration": ["Flow Duration", "duration", "flow_duration"],
    "tot_fwd_pkts": ["Tot Fwd Pkts", "Total Fwd Packets", "tot_fwd_pkts"],
    "tot_bwd_pkts": ["Tot Bwd Pkts", "Total Backward Packets", "tot_bwd_pkts"],
    "totlen_fwd_pkts": ["TotLen Fwd Pkts", "Total Length of Fwd Packets", "totlen_fwd_pkts"],
    "totlen_bwd_pkts": ["TotLen Bwd Pkts", "Total Length of Bwd Packets", "totlen_bwd_pkts"],
    
    # Packet lengths
    "fwd_pkt_len_max": ["Fwd Pkt Len Max", "Fwd Packet Length Max"],
    "fwd_pkt_len_min": ["Fwd Pkt Len Min", "Fwd Packet Length Min"],
    "fwd_pkt_len_mean": ["Fwd Pkt Len Mean", "Fwd Packet Length Mean"],
    "bwd_pkt_len_max": ["Bwd Pkt Len Max", "Bwd Packet Length Max"],
    "bwd_pkt_len_mean": ["Bwd Pkt Len Mean", "Bwd Packet Length Mean"],
    
    # Flow rates
    "flow_byts_s": ["Flow Byts/s", "Flow Bytes/s", "flow_byts_s"],
    "flow_pkts_s": ["Flow Pkts/s", "Flow Packets/s", "flow_pkts_s"],
    
    # Flags
    "fwd_psh_flags": ["Fwd PSH Flags", "fwd_psh_flags"],
    "syn_flag_cnt": ["SYN Flag Cnt", "SYN Flag Count"],
    "rst_flag_cnt": ["RST Flag Cnt", "RST Flag Count"],
    "ack_flag_cnt": ["ACK Flag Cnt", "ACK Flag Count"],
    
    # Label
    "label": ["Label", "label", "attack_type", "class"],
    
    # Timestamp
    "timestamp": ["Timestamp", "timestamp", "time", "Flow Start Time"],
}

FIREWALL_COLUMN_MAP = {
    "src_ip": ["Src IP", "Source IP", "src_ip", "source_ip", "SrcIP", "src.ip"],
    "dst_ip": ["Dst IP", "Destination IP", "dst_ip", "dest_ip", "DstIP", "dst.ip"],
    "port": ["Dst Port", "Destination Port", "dst_port", "port", "DstPort", "dst.port"],
    "protocol": ["Protocol", "protocol", "proto"],
    "bytes": ["TotLen Fwd Pkts", "Tot Fwd Pkts", "Total Fwd Packets", "bytes", "total_bytes", "Bytes"],
    "packet_count": ["Tot Fwd Pkts", "Flow Pkts/s", "packets", "packet_count", "Packets"],
    "action": ["Label", "label", "action", "Action"],
    "timestamp": ["Timestamp", "timestamp", "time", "Flow Start Time"],
}

WEB_COLUMN_MAP = {
    "src_ip": ["client_ip", "src_ip", "source_ip", "remote_addr"],
    "url": ["uri", "url", "request_uri", "path"],
    "method": ["method", "http_method", "request_method"],
    "status_code": ["status", "status_code", "response_code"],
    "user_agent": ["user_agent", "http_user_agent", "agent"],
    "response_time": ["response_time", "duration", "latency"],
    "bytes_sent": ["bytes_sent", "body_bytes_sent", "size"],
    "timestamp": ["timestamp", "time", "@timestamp"],
}

FLOW_COLUMN_MAP = {
    "src_ip": ["Src IP", "Source IP", "src_ip", "id.orig_h"],
    "dst_ip": ["Dst IP", "Destination IP", "dst_ip", "id.resp_h"],
    "session_duration": ["Flow Duration", "duration", "session_duration"],
    "byte_delta": ["TotLen Fwd Pkts", "Total Fwd Bytes", "bytes", "orig_bytes"],
    "connection_count": ["Tot Bwd Pkts", "Total Backward Packets", "conn_count", "connections"],
    "protocol": ["Protocol", "protocol", "proto"],
    "dst_port": ["Dst Port", "Destination Port", "dst_port", "id.resp_p"],
    "timestamp": ["Timestamp", "timestamp", "ts"],
    "label": ["Label", "label", "attack_type"],
}


def find_column(row: Dict[str, Any], candidates: List[str]) -> Optional[Any]:
    """
    Find column value from multiple candidate names.
    
    Args:
        row: CSV row dictionary
        candidates: List of possible column names
        
    Returns:
        Column value or None if not found
    """
    for candidate in candidates:
        if candidate in row:
            return row[candidate]
    return None


def safe_float(value: Any, default: float = 0.0) -> float:
    """
    Safely convert value to float, handling infinity and invalid values.
    
    CICIDS2018 dataset contains 'Infinity', 'inf', and '-inf' values.
    
    Args:
        value: Value to convert
        default: Default value if conversion fails
        
    Returns:
        float: Converted value or default
    """
    if value is None:
        return default
    
    str_val = str(value).strip().lower()
    
    # Handle infinity values
    if str_val in ('infinity', 'inf', '+inf'):
        return 1e10  # Large but finite value
    if str_val in ('-infinity', '-inf'):
        return -1e10
    if str_val in ('nan', '', 'none', 'null'):
        return default
    
    try:
        result = float(value)
        # Check for actual infinity from float conversion
        if result == float('inf'):
            return 1e10
        if result == float('-inf'):
            return -1e10
        if result != result:  # NaN check
            return default
        return result
    except (ValueError, TypeError):
        return default


def safe_int(value: Any, default: int = 0) -> int:
    """
    Safely convert value to int, handling infinity and invalid values.
    
    Args:
        value: Value to convert
        default: Default value if conversion fails
        
    Returns:
        int: Converted value or default
    """
    return int(safe_float(value, float(default)))


def get_label(row: Dict[str, Any]) -> str:
    """
    Extract and normalize the label from a CICIDS row.
    
    Args:
        row: CSV row dictionary
        
    Returns:
        str: Normalized label (uppercase)
    """
    label_candidates = ["Label", "label", "attack_type", "class"]
    label = find_column(row, label_candidates)
    
    if label is None or str(label).strip() == '':
        return "UNKNOWN"
    
    return str(label).strip().upper()


def is_benign(row: Dict[str, Any]) -> bool:
    """
    Check if a row represents benign traffic.
    
    Args:
        row: CSV row dictionary
        
    Returns:
        bool: True if benign traffic
    """
    label = get_label(row)
    return label in ("BENIGN", "NORMAL", "UNKNOWN")


def map_csv_to_firewall(row: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """
    Map CSV row to firewall log format.
    
    Handles CICIDS2017/2018 datasets with infinite values and missing labels.
    
    Args:
        row: CSV row dictionary
        
    Returns:
        Firewall log payload or None if mapping fails
    """
    try:
        src_ip = find_column(row, FIREWALL_COLUMN_MAP["src_ip"])
        dst_ip = find_column(row, FIREWALL_COLUMN_MAP["dst_ip"])
        port = find_column(row, FIREWALL_COLUMN_MAP["port"])
        
        if not all([src_ip, dst_ip, port]):
            return None
        
        # Validate IPs (skip rows with invalid IPs)
        src_ip_str = str(src_ip).strip()
        dst_ip_str = str(dst_ip).strip()
        if not src_ip_str or not dst_ip_str:
            return None
        
        # Map CICIDS labels to actions
        label = get_label(row)
        action = "allow" if label in ("BENIGN", "NORMAL", "UNKNOWN") else "deny"
        
        # Handle port with safe conversion
        port_val = safe_int(port, 0)
        if port_val <= 0 or port_val > 65535:
            port_val = 80  # Default to HTTP
        
        # Protocol mapping (numeric to string)
        protocol_raw = find_column(row, FIREWALL_COLUMN_MAP["protocol"])
        protocol = map_protocol(protocol_raw)
        
        return {
            "source_ip": src_ip_str,  # Schema alias
            "dest_ip": dst_ip_str,    # Schema alias
            "dst_port": port_val,     # Schema alias
            "protocol": protocol,
            "total_bytes": safe_int(find_column(row, FIREWALL_COLUMN_MAP["bytes"]), 0),  # Schema alias
            "packet_count": max(1, safe_int(find_column(row, FIREWALL_COLUMN_MAP["packet_count"]), 1)),
            "action": action,
            "timestamp": find_column(row, FIREWALL_COLUMN_MAP["timestamp"]),
        }
    except Exception as e:
        logger.debug(f"Failed to map firewall row: {e}")
        return None


def map_protocol(protocol_raw: Any) -> str:
    """
    Map protocol number or string to protocol name.
    
    CICIDS2018 uses numeric protocol values (6=TCP, 17=UDP, etc.)
    
    Args:
        protocol_raw: Protocol number or name
        
    Returns:
        str: Protocol name
    """
    if protocol_raw is None:
        return "TCP"
    
    proto_str = str(protocol_raw).strip()
    
    # If already a string name
    if proto_str.upper() in ("TCP", "UDP", "ICMP", "GRE", "ESP", "AH"):
        return proto_str.upper()
    
    # Numeric protocol mapping (IANA protocol numbers)
    proto_map = {
        "0": "HOPOPT",
        "1": "ICMP",
        "6": "TCP",
        "17": "UDP",
        "47": "GRE",
        "50": "ESP",
        "51": "AH",
        "58": "ICMPv6",
    }
    
    return proto_map.get(proto_str, "TCP")


def map_csv_to_web(row: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """
    Map CSV row to web log format.
    
    Args:
        row: CSV row dictionary
        
    Returns:
        Web log payload or None if mapping fails
    """
    try:
        src_ip = find_column(row, WEB_COLUMN_MAP["src_ip"])
        url = find_column(row, WEB_COLUMN_MAP["url"])
        status_code = find_column(row, WEB_COLUMN_MAP["status_code"])
        
        if not all([src_ip, url, status_code]):
            return None
        
        return {
            "src_ip": str(src_ip).strip(),
            "url": str(url).strip(),
            "method": find_column(row, WEB_COLUMN_MAP["method"]) or "GET",
            "status_code": int(float(str(status_code).strip())),
            "user_agent": find_column(row, WEB_COLUMN_MAP["user_agent"]),
            "response_time": int(float(find_column(row, WEB_COLUMN_MAP["response_time"]) or 0)),
            "bytes_sent": int(float(find_column(row, WEB_COLUMN_MAP["bytes_sent"]) or 0)),
            "timestamp": find_column(row, WEB_COLUMN_MAP["timestamp"]),
        }
    except (ValueError, TypeError) as e:
        logger.debug(f"Failed to map web row: {e}")
        return None


def map_csv_to_flow(row: Dict[str, Any], row_num: int = 0) -> Optional[Dict[str, Any]]:
    """
    Map CSV row to flow log format.
    
    Optimized for CICIDS2018 Kaggle dataset which does NOT have IP columns.
    Generates synthetic IPs based on row data hash for consistency.
    
    Args:
        row: CSV row dictionary
        row_num: Row number for debug logging
        
    Returns:
        Flow log payload or None if mapping fails
    """
    try:
        # CICIDS2018 Kaggle dataset does NOT have Src IP/Dst IP columns
        # We check if IPs exist, otherwise generate synthetic ones
        src_ip = find_column(row, FLOW_COLUMN_MAP["src_ip"])
        dst_ip = find_column(row, FLOW_COLUMN_MAP["dst_ip"])
        
        # If no IPs in dataset, generate synthetic ones based on port/protocol
        if not src_ip or not dst_ip:
            # Use port and timestamp to generate deterministic IPs
            dst_port = safe_int(row.get("Dst Port", 0), 0)
            timestamp = row.get("Timestamp", "")
            
            # Generate synthetic IPs: use hash for consistency
            import hashlib
            hash_input = f"{dst_port}:{timestamp}".encode()
            hash_val = int(hashlib.md5(hash_input).hexdigest()[:8], 16)
            
            # Generate RFC1918 private IPs
            src_ip = f"192.168.{(hash_val >> 8) & 255}.{hash_val & 255}"
            dst_ip = f"10.0.{(hash_val >> 16) & 255}.{(hash_val >> 24) & 255}"
            
            if row_num == 0:
                logger.info(f"DEBUG: No IP columns found. Generated synthetic IPs: {src_ip} -> {dst_ip}")
        
        src_ip_str = str(src_ip).strip()
        dst_ip_str = str(dst_ip).strip()
        
        # Handle port with validation
        port_val = safe_int(row.get("Dst Port"), 0)
        if port_val <= 0 or port_val > 65535:
            port_val = 80  # Default to HTTP port
        
        # Protocol mapping (CICIDS2018 uses numeric: 0=HOPOPT, 6=TCP, 17=UDP)
        protocol_raw = row.get("Protocol", 6)
        protocol = map_protocol(protocol_raw)
        
        # Duration in microseconds -> seconds (CICIDS uses microseconds)
        duration_raw = safe_float(row.get("Flow Duration", 0), 0)
        # If duration > 1 million, assume it's in microseconds
        if duration_raw > 1_000_000:
            duration = duration_raw / 1_000_000
        else:
            duration = duration_raw
        
        # Calculate total bytes (fwd + bwd)
        fwd_bytes = safe_int(row.get("TotLen Fwd Pkts", 0), 0)
        bwd_bytes = safe_int(row.get("TotLen Bwd Pkts", 0), 0)
        total_bytes = fwd_bytes + bwd_bytes
        
        # Calculate total packets
        fwd_pkts = safe_int(row.get("Tot Fwd Pkts", 0), 0)
        bwd_pkts = safe_int(row.get("Tot Bwd Pkts", 0), 0)
        total_pkts = fwd_pkts + bwd_pkts
        
        payload = {
            "source_ip": src_ip_str,  # Schema alias
            "dest_ip": dst_ip_str,    # Schema alias
            "duration": max(0.0, duration),  # Schema alias for session_duration
            "total_bytes": max(0, total_bytes),  # Schema alias for byte_delta
            "conn_count": max(1, total_pkts) if total_pkts > 0 else 1,  # Schema alias
            "protocol": protocol,
            "dest_port": port_val,  # Schema alias for dst_port
            "packets_sent": fwd_pkts,
            "packets_received": bwd_pkts,
            "timestamp": row.get("Timestamp"),
        }
        
        # Debug logging for first row
        if row_num == 0:
            logger.info(f"DEBUG ROW 0: Mapped CSV -> JSON: {payload}")
        
        return payload
        
    except Exception as e:
        if row_num == 0:
            logger.error(f"DEBUG ROW 0: Failed to map flow row: {e}")
            logger.error(f"DEBUG ROW 0: Row keys: {list(row.keys())[:10]}")
        return None


def map_cicids_to_flow(row: Dict[str, Any], row_num: int = 0) -> Optional[Dict[str, Any]]:
    """
    Map CICIDS2018 CSV row to flow log format.
    
    This is the recommended mapper for CICIDS2018 Kaggle dataset files
    like 02-15-2018.csv and 02-21-2018.csv.
    
    Args:
        row: CSV row dictionary
        row_num: Row number for debug logging
        
    Returns:
        Flow log payload or None if mapping fails
    """
    return map_csv_to_flow(row, row_num)


def generate_synthetic_firewall() -> Dict[str, Any]:
    """Generate synthetic firewall log."""
    return {
        "src_ip": f"192.168.{random.randint(1, 254)}.{random.randint(1, 254)}",
        "dst_ip": f"10.0.{random.randint(0, 10)}.{random.randint(1, 254)}",
        "port": random.choice([80, 443, 22, 3389, 8080, 8443, 3306, 5432]),
        "protocol": random.choice(["TCP", "UDP", "ICMP"]),
        "bytes": random.randint(64, 65535),
        "packet_count": random.randint(1, 100),
        "action": random.choices(["allow", "deny"], weights=[0.9, 0.1])[0],
    }


def generate_synthetic_web() -> Dict[str, Any]:
    """Generate synthetic web log."""
    urls = [
        "/api/login", "/api/users", "/api/products", "/api/orders",
        "/admin/dashboard", "/static/main.js", "/images/logo.png",
        "/../../../etc/passwd",  # Attack simulation
        "/api/users?id=1 OR 1=1",  # SQL injection simulation
    ]
    return {
        "src_ip": f"203.{random.randint(0, 255)}.{random.randint(0, 255)}.{random.randint(1, 254)}",
        "url": random.choice(urls),
        "method": random.choice(["GET", "POST", "PUT", "DELETE"]),
        "status_code": random.choices([200, 201, 400, 401, 403, 404, 500], 
                                       weights=[0.6, 0.1, 0.1, 0.05, 0.05, 0.05, 0.05])[0],
        "user_agent": random.choice([
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)",
            "curl/7.68.0",
            "python-requests/2.28.1",
            "sqlmap/1.6",  # Attack tool simulation
        ]),
        "response_time": random.randint(10, 5000),
        "bytes_sent": random.randint(100, 100000),
    }


def generate_synthetic_flow() -> Dict[str, Any]:
    """Generate synthetic flow log."""
    return {
        "src_ip": f"172.16.{random.randint(0, 255)}.{random.randint(1, 254)}",
        "dst_ip": f"8.8.{random.randint(0, 255)}.{random.randint(1, 254)}",
        "session_duration": random.uniform(0.1, 7200),
        "byte_delta": random.randint(100, 10_000_000),
        "connection_count": random.randint(1, 500),
        "protocol": random.choice(["TCP", "UDP"]),
        "dst_port": random.choice([80, 443, 53, 123, 8080]),
    }


def generate_synthetic_system() -> Dict[str, Any]:
    """Generate synthetic system log."""
    events = [
        ("4624", "info", "Successful login"),
        ("4625", "warning", "Failed login attempt"),
        ("4648", "info", "Explicit credential logon"),
        ("4672", "info", "Special privileges assigned"),
        ("4688", "info", "New process created"),
        ("4697", "warning", "Service installed"),
        ("7045", "warning", "New service created"),
    ]
    event_id, severity, message = random.choice(events)
    
    return {
        "hostname": f"server-{random.randint(1, 100):03d}",
        "event_id": event_id,
        "severity": severity,
        "message": f"{message} by user admin{random.randint(1, 10)}",
        "source_ip": f"192.168.1.{random.randint(1, 254)}",
        "process_name": random.choice(["sshd", "httpd", "nginx", "postgres", "explorer.exe"]),
        "user": f"user{random.randint(1, 100)}",
    }


class LogReplayer:
    """
    Async log replayer for testing the ingestion API.
    
    Features:
    - CSV file reading with column mapping
    - Configurable replay rate
    - Multiple log type support
    - Async HTTP for high throughput
    """
    
    def __init__(
        self,
        base_url: str = "http://localhost:8000",
        rate: float = 100.0,
        timeout: float = 30.0,
    ):
        """
        Initialize replayer.
        
        Args:
            base_url: API base URL
            rate: Target logs per second
            timeout: HTTP request timeout
        """
        self.base_url = base_url.rstrip("/")
        self.rate = rate
        self.timeout = timeout
        self.delay = 1.0 / rate if rate > 0 else 0
        self.stats = ReplayStats()
    
    async def check_api_health(self, client: httpx.AsyncClient) -> bool:
        """Check if API is healthy before replay."""
        try:
            response = await client.get(f"{self.base_url}/health")
            return response.status_code == 200
        except Exception as e:
            logger.error(f"Health check failed: {e}")
            return False
    
    async def send_log(
        self,
        client: httpx.AsyncClient,
        endpoint: str,
        payload: Dict[str, Any]
    ) -> bool:
        """
        Send a single log to the API.
        
        Args:
            client: HTTP client
            endpoint: Target endpoint
            payload: Log data
            
        Returns:
            bool: True if successful
        """
        try:
            response = await client.post(
                f"{self.base_url}/ingest/{endpoint}",
                json=payload,
                timeout=self.timeout,
            )
            return response.status_code in (200, 201, 202)
        except Exception as e:
            logger.debug(f"Send failed: {e}")
            return False
    
    async def replay_csv(
        self,
        file_path: Path,
        log_type: str = "firewall",
        benign_only: bool = False,
        limit: Optional[int] = None
    ) -> None:
        """
        Replay logs from CSV file.
        
        Args:
            file_path: Path to CSV file
            log_type: Type of logs (firewall, web, flow)
            benign_only: If True, only replay benign (non-attack) traffic
            limit: Maximum number of rows to process (None = all)
        """
        logger.info(f"Loading CSV: {file_path}")
        
        # Select mapper based on log type
        mapper = {
            "firewall": map_csv_to_firewall,
            "web": map_csv_to_web,
            "flow": map_csv_to_flow,
        }.get(log_type)
        
        if not mapper:
            logger.error(f"Unknown log type: {log_type}")
            return
        
        self.stats.start_time = time.time()
        
        async with httpx.AsyncClient() as client:
            # Health check
            if not await self.check_api_health(client):
                logger.error("API health check failed. Is the server running?")
                return
            
            filter_msg = " (benign only)" if benign_only else ""
            limit_msg = f" (limit: {limit})" if limit else ""
            logger.info(f"Starting replay at {self.rate} logs/sec{filter_msg}{limit_msg}")
            
            skipped = 0
            row_num = 0
            with open(file_path, "r", encoding="utf-8-sig", errors="ignore") as f:
                reader = csv.DictReader(f)
                
                for row in reader:
                    # Check limit
                    if limit and self.stats.total_sent >= limit:
                        logger.info(f"Reached limit of {limit} rows")
                        break
                    
                    # Filter benign traffic if requested
                    if benign_only and not is_benign(row):
                        skipped += 1
                        row_num += 1
                        continue
                    
                    # Pass row_num for debug logging (only first row logs details)
                    payload = mapper(row, row_num) if log_type == "flow" else mapper(row)
                    row_num += 1
                    
                    if not payload:
                        if row_num <= 3:
                            logger.warning(f"Row {row_num}: mapper returned None")
                        continue
                    
                    self.stats.total_sent += 1
                    success = await self.send_log(client, log_type, payload)
                    
                    if success:
                        self.stats.successful += 1
                    else:
                        self.stats.failed += 1
                    
                    # Progress logging
                    if self.stats.total_sent % 100 == 0:
                        elapsed = time.time() - self.stats.start_time
                        actual_rate = self.stats.total_sent / elapsed if elapsed > 0 else 0
                        logger.info(
                            f"Progress: {self.stats.total_sent} logs, "
                            f"{actual_rate:.1f}/sec, "
                            f"{self.stats.failed} failed"
                        )
                    
                    # Rate limiting
                    await asyncio.sleep(self.delay)
        
        if benign_only:
            logger.info(f"Skipped {skipped} attack records (benign_only=True)")
        logger.info(self.stats.report())
    
    async def replay_synthetic(
        self,
        count: int = 1000,
        log_types: Optional[List[str]] = None
    ) -> None:
        """
        Generate and replay synthetic logs.
        
        Args:
            count: Number of logs to generate
            log_types: List of log types to generate
        """
        if log_types is None:
            log_types = ["firewall", "web", "flow", "system"]
        
        generators = {
            "firewall": generate_synthetic_firewall,
            "web": generate_synthetic_web,
            "flow": generate_synthetic_flow,
            "system": generate_synthetic_system,
        }
        
        self.stats.start_time = time.time()
        
        async with httpx.AsyncClient() as client:
            # Health check
            if not await self.check_api_health(client):
                logger.error("API health check failed. Is the server running?")
                return
            
            logger.info(f"Generating {count} synthetic logs at {self.rate} logs/sec")
            
            for i in range(count):
                log_type = random.choice(log_types)
                generator = generators[log_type]
                payload = generator()
                
                self.stats.total_sent += 1
                success = await self.send_log(client, log_type, payload)
                
                if success:
                    self.stats.successful += 1
                else:
                    self.stats.failed += 1
                
                # Progress logging
                if self.stats.total_sent % 100 == 0:
                    elapsed = time.time() - self.stats.start_time
                    actual_rate = self.stats.total_sent / elapsed if elapsed > 0 else 0
                    logger.info(
                        f"Progress: {self.stats.total_sent}/{count} logs, "
                        f"{actual_rate:.1f}/sec, "
                        f"{self.stats.failed} failed"
                    )
                
                # Rate limiting
                await asyncio.sleep(self.delay)
        
        logger.info(self.stats.report())


def main():
    """Main entry point."""
    parser = argparse.ArgumentParser(
        description="Log Replayer for IDS Ingestion API",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Replay firewall logs from CSV
  python log_replayer.py --file data/sample_firewall.csv --type firewall --rate 50
  
  # Replay web logs from CSV
  python log_replayer.py --file data/access.log.csv --type web --rate 100
  
  # Generate 1000 synthetic logs
  python log_replayer.py --synthetic --count 1000 --rate 200
  
  # Target a different API endpoint
  python log_replayer.py --synthetic --url http://192.168.1.10:8000
"""
    )
    
    parser.add_argument(
        "--file", "-f",
        type=Path,
        help="CSV file path to replay"
    )
    parser.add_argument(
        "--type", "-t",
        choices=["firewall", "web", "flow", "system"],
        default="firewall",
        help="Log type (default: firewall)"
    )
    parser.add_argument(
        "--rate", "-r",
        type=float,
        default=100.0,
        help="Target logs per second (default: 100)"
    )
    parser.add_argument(
        "--url", "-u",
        default="http://localhost:8000",
        help="API base URL (default: http://localhost:8000)"
    )
    parser.add_argument(
        "--synthetic", "-s",
        action="store_true",
        help="Generate synthetic data instead of reading CSV"
    )
    parser.add_argument(
        "--count", "-c",
        type=int,
        default=1000,
        help="Number of synthetic logs to generate (default: 1000)"
    )
    parser.add_argument(
        "--verbose", "-v",
        action="store_true",
        help="Enable verbose logging"
    )
    parser.add_argument(
        "--benign-only", "-b",
        action="store_true",
        help="Only replay benign (non-attack) traffic from CICIDS datasets"
    )
    parser.add_argument(
        "--limit", "-l",
        type=int,
        default=None,
        help="Maximum number of rows to process (default: all)"
    )
    
    args = parser.parse_args()
    
    if args.verbose:
        logging.getLogger().setLevel(logging.DEBUG)
    
    replayer = LogReplayer(
        base_url=args.url,
        rate=args.rate,
    )
    
    if args.synthetic:
        asyncio.run(replayer.replay_synthetic(count=args.count))
    elif args.file:
        if not args.file.exists():
            logger.error(f"File not found: {args.file}")
            logger.info("Use --synthetic to generate test data instead")
            sys.exit(1)
        asyncio.run(replayer.replay_csv(args.file, args.type, benign_only=args.benign_only, limit=args.limit))
    else:
        logger.info("No file specified, falling back to synthetic data")
        asyncio.run(replayer.replay_synthetic(count=args.count))


if __name__ == "__main__":
    main()
