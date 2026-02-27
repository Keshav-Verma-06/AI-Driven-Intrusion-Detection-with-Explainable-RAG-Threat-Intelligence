"""
Utility Functions for Module 1 Data Ingestion Layer.

This module provides helper functions for common operations:
- Timestamp normalization (critical for correlating events across sources)
- IP address validation (essential for threat intelligence)
- String sanitization (prevents injection attacks)

Why This Approach:
- Zero-Day detection requires precise timestamp alignment across log sources
  to identify attack chains and lateral movement patterns.
- IP validation ensures data quality for downstream ML models.
- Centralized utilities reduce code duplication and ensure consistency.
"""

import ipaddress
import logging
import re
from datetime import datetime, timezone
from typing import Optional
from uuid import UUID, uuid4

logger = logging.getLogger(__name__)


def generate_event_id() -> str:
    """
    Generate a unique event identifier.
    
    UUID4 provides 122 bits of randomness, ensuring uniqueness across
    distributed systems without coordination.
    
    Returns:
        str: UUID4 string for event identification
    """
    return str(uuid4())


def validate_uuid(value: str) -> bool:
    """
    Validate UUID format.
    
    Args:
        value: String to validate as UUID
        
    Returns:
        bool: True if valid UUID, False otherwise
    """
    try:
        UUID(value)
        return True
    except (ValueError, AttributeError):
        return False


def validate_ip_address(ip: str) -> bool:
    """
    Validate IPv4 or IPv6 address format.
    
    Strict validation prevents malformed data from entering the pipeline,
    which could cause issues in downstream threat correlation.
    
    Args:
        ip: IP address string to validate
        
    Returns:
        bool: True if valid IP address, False otherwise
    """
    try:
        ipaddress.ip_address(ip)
        return True
    except ValueError:
        return False


def normalize_ip_address(ip: str) -> Optional[str]:
    """
    Normalize IP address to standard format.
    
    Handles edge cases like:
    - IPv4-mapped IPv6 addresses
    - Leading zeros in IPv4 octets
    - Compressed vs expanded IPv6 notation
    
    Args:
        ip: Raw IP address string
        
    Returns:
        Optional[str]: Normalized IP or None if invalid
    """
    try:
        parsed = ipaddress.ip_address(ip)
        # Convert IPv4-mapped IPv6 to IPv4 for consistency
        if isinstance(parsed, ipaddress.IPv6Address) and parsed.ipv4_mapped:
            return str(parsed.ipv4_mapped)
        return str(parsed)
    except ValueError:
        logger.warning(f"Invalid IP address encountered: {ip}")
        return None


def is_private_ip(ip: str) -> bool:
    """
    Check if IP address is in private/reserved range.
    
    Useful for filtering internal traffic vs external threats
    in anomaly detection models.
    
    Args:
        ip: IP address string
        
    Returns:
        bool: True if private/reserved, False otherwise
    """
    try:
        parsed = ipaddress.ip_address(ip)
        return parsed.is_private or parsed.is_reserved or parsed.is_loopback
    except ValueError:
        return False


def normalize_timestamp(timestamp: str) -> str:
    """
    Normalize various timestamp formats to ISO8601 UTC.
    
    Security logs come from diverse sources with different timestamp formats:
    - Unix epoch (integer or float)
    - ISO8601 with various timezone representations
    - Common log format timestamps
    - Custom application formats
    
    Normalizing to ISO8601 UTC enables:
    - Accurate event correlation across sources
    - Chronological attack chain reconstruction
    - Time-series analysis for anomaly detection
    
    Args:
        timestamp: Raw timestamp string
        
    Returns:
        str: ISO8601 formatted timestamp in UTC
    """
    # Try parsing as Unix epoch (integer or float)
    try:
        epoch = float(timestamp)
        dt = datetime.fromtimestamp(epoch, tz=timezone.utc)
        return dt.isoformat()
    except (ValueError, TypeError, OSError):
        pass
    
    # Common timestamp formats to try
    formats = [
        "%Y-%m-%dT%H:%M:%S.%fZ",           # ISO8601 with microseconds and Z
        "%Y-%m-%dT%H:%M:%SZ",               # ISO8601 without microseconds
        "%Y-%m-%dT%H:%M:%S.%f%z",           # ISO8601 with timezone offset
        "%Y-%m-%dT%H:%M:%S%z",              # ISO8601 with timezone offset, no micros
        "%Y-%m-%d %H:%M:%S.%f",             # Space-separated with microseconds
        "%Y-%m-%d %H:%M:%S",                # Space-separated without microseconds
        "%d/%b/%Y:%H:%M:%S %z",             # Common Log Format
        "%b %d %H:%M:%S",                   # Syslog format (no year)
        "%Y/%m/%d %H:%M:%S",                # Slashed date format
        "%m/%d/%Y %H:%M:%S",                # US date format
    ]
    
    for fmt in formats:
        try:
            dt = datetime.strptime(timestamp, fmt)
            # If no timezone info, assume UTC
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc).isoformat()
        except ValueError:
            continue
    
    # If all parsing fails, log warning and return current time
    logger.warning(f"Could not parse timestamp: {timestamp}, using current time")
    return datetime.now(timezone.utc).isoformat()


def get_current_timestamp() -> str:
    """
    Get current UTC timestamp in ISO8601 format.
    
    Returns:
        str: Current timestamp in ISO8601 format
    """
    return datetime.now(timezone.utc).isoformat()


def sanitize_string(value: str, max_length: int = 1000) -> str:
    """
    Sanitize string input for safe storage and processing.
    
    Prevents:
    - Injection attacks via control characters
    - Buffer overflow via excessive length
    - NULL byte injection
    
    Args:
        value: Raw string input
        max_length: Maximum allowed string length
        
    Returns:
        str: Sanitized string
    """
    if not isinstance(value, str):
        return str(value)[:max_length]
    
    # Remove NULL bytes and control characters (except newlines and tabs)
    sanitized = re.sub(r'[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]', '', value)
    
    # Truncate to max length
    return sanitized[:max_length]


def validate_port(port: int) -> bool:
    """
    Validate TCP/UDP port number.
    
    Args:
        port: Port number to validate
        
    Returns:
        bool: True if valid port (1-65535), False otherwise
    """
    return isinstance(port, int) and 1 <= port <= 65535


def categorize_port(port: int) -> str:
    """
    Categorize port number for feature engineering.
    
    Port categories are useful features for anomaly detection:
    - Well-known ports (1-1023): System services, often targeted
    - Registered ports (1024-49151): Application services
    - Dynamic ports (49152-65535): Ephemeral connections
    
    Args:
        port: Port number
        
    Returns:
        str: Port category
    """
    if 1 <= port <= 1023:
        return "well-known"
    elif 1024 <= port <= 49151:
        return "registered"
    elif 49152 <= port <= 65535:
        return "dynamic"
    else:
        return "invalid"


def extract_domain_from_url(url: str) -> Optional[str]:
    """
    Extract domain from URL for threat intelligence correlation.
    
    Args:
        url: Full URL string
        
    Returns:
        Optional[str]: Domain name or None if extraction fails
    """
    # Simple regex for domain extraction
    pattern = r'(?:https?://)?(?:www\.)?([^/:\s]+)'
    match = re.match(pattern, url)
    if match:
        return match.group(1).lower()
    return None


def calculate_byte_rate(bytes_count: int, duration_seconds: float) -> float:
    """
    Calculate bytes per second rate.
    
    Useful for detecting:
    - Data exfiltration (high outbound rate)
    - DDoS attacks (high inbound rate)
    - Anomalous transfer patterns
    
    Args:
        bytes_count: Total bytes transferred
        duration_seconds: Time duration in seconds
        
    Returns:
        float: Bytes per second rate
    """
    if duration_seconds <= 0:
        return 0.0
    return bytes_count / duration_seconds


def severity_to_numeric(severity: str) -> int:
    """
    Convert severity string to numeric value for ML features.
    
    Higher values indicate more severe events:
    - DEBUG/TRACE: 0-1
    - INFO/NOTICE: 2-3
    - WARN/WARNING: 4-5
    - ERROR/ERR: 6-7
    - CRITICAL/FATAL/EMERGENCY: 8-10
    
    Args:
        severity: Severity level string
        
    Returns:
        int: Numeric severity (0-10)
    """
    severity_map = {
        "trace": 0,
        "debug": 1,
        "info": 2,
        "notice": 3,
        "warn": 4,
        "warning": 5,
        "error": 6,
        "err": 7,
        "critical": 8,
        "crit": 8,
        "fatal": 9,
        "emergency": 10,
        "emerg": 10,
    }
    return severity_map.get(severity.lower().strip(), 5)
