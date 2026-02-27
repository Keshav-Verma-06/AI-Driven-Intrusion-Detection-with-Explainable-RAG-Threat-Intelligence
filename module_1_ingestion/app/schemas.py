"""
Pydantic Schema Definitions for Module 1 Data Ingestion Layer.

This module defines the data models for heterogeneous security log ingestion:
- FirewallLog: Network perimeter events
- WebLog: HTTP/HTTPS request events
- SystemLog: Operating system events
- FlowLog: Network flow/session data

All models normalize to UnifiedLog for consistent downstream processing.

Why This Approach:
- Pydantic v2 provides 5-50x performance improvement over v1
- Strong typing catches data quality issues at ingestion time
- Normalization ensures autoencoders receive consistent feature vectors
- Raw payload preservation enables RAG-based threat explanation
"""

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, Optional
from uuid import UUID

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    field_validator,
    model_validator,
)

from .utils import (
    generate_event_id,
    get_current_timestamp,
    normalize_ip_address,
    normalize_timestamp,
    sanitize_string,
    severity_to_numeric,
    validate_ip_address,
    validate_port,
)


class LogType(str, Enum):
    """
    Enumeration of supported log source types.
    
    Each type maps to a distinct data schema and normalization logic.
    This categorization is critical for:
    - Feature engineering in downstream ML models
    - RAG context retrieval for threat explanation
    - Dashboard filtering and visualization
    """
    FIREWALL = "firewall"
    WEB = "web"
    SYSTEM = "system"
    FLOW = "flow"


class FirewallAction(str, Enum):
    """
    Standard firewall actions for normalization.
    
    Different firewall vendors use varying terminology:
    - Cisco: permit/deny
    - iptables: ACCEPT/DROP/REJECT
    - Windows: Allow/Block
    
    Normalizing to this enum enables consistent analysis.
    """
    ALLOW = "allow"
    DENY = "deny"
    DROP = "drop"
    REJECT = "reject"
    UNKNOWN = "unknown"


class HttpMethod(str, Enum):
    """Standard HTTP methods for web log validation."""
    GET = "GET"
    POST = "POST"
    PUT = "PUT"
    DELETE = "DELETE"
    PATCH = "PATCH"
    HEAD = "HEAD"
    OPTIONS = "OPTIONS"
    TRACE = "TRACE"
    CONNECT = "CONNECT"


class SeverityLevel(str, Enum):
    """
    Standardized severity levels following syslog convention.
    
    Consistent severity enables:
    - Alert prioritization in SIEM
    - Feature engineering for anomaly detection
    - Dashboard filtering by criticality
    """
    DEBUG = "debug"
    INFO = "info"
    NOTICE = "notice"
    WARNING = "warning"
    ERROR = "error"
    CRITICAL = "critical"
    EMERGENCY = "emergency"


class UnifiedLog(BaseModel):
    """
    Normalized log schema for downstream processing.
    
    This unified format ensures:
    - Consistent feature vectors for autoencoder training
    - Standardized fields for RAG context embedding
    - Common schema for SIEM integration
    
    All source-specific fields map to this structure through normalization.
    
    Attributes:
        event_id: Unique identifier (UUID4 string)
        source_ip: Origin IP address (normalized)
        dest_ip: Destination IP (optional, for network events)
        port: Target port number (optional)
        protocol: Network protocol (optional)
        action: Event action/outcome
        bytes_transferred: Data volume in bytes
        timestamp: ISO8601 UTC timestamp
        log_type: Source category enum
        severity_numeric: Numeric severity (0-10) for ML
        raw_payload: Original data for audit/RAG
    """
    
    model_config = ConfigDict(
        str_strip_whitespace=True,
        validate_assignment=True,
        extra="forbid",
        json_schema_extra={
            "example": {
                "event_id": "550e8400-e29b-41d4-a716-446655440000",
                "source_ip": "192.168.1.100",
                "dest_ip": "10.0.0.1",
                "port": 443,
                "protocol": "TCP",
                "action": "allow",
                "bytes_transferred": 1024,
                "timestamp": "2024-01-15T10:30:00Z",
                "log_type": "firewall",
                "severity_numeric": 2,
                "raw_payload": {}
            }
        }
    )
    
    event_id: str = Field(
        default_factory=generate_event_id,
        description="Unique event identifier (UUID4)"
    )
    source_ip: str = Field(
        ...,
        min_length=7,
        max_length=45,
        description="Source IP address"
    )
    dest_ip: Optional[str] = Field(
        default=None,
        description="Destination IP address"
    )
    port: Optional[int] = Field(
        default=None,
        ge=1,
        le=65535,
        description="Target port number"
    )
    protocol: Optional[str] = Field(
        default=None,
        max_length=20,
        description="Network protocol (TCP, UDP, ICMP, etc.)"
    )
    action: str = Field(
        default="observed",
        max_length=50,
        description="Event action or outcome"
    )
    bytes_transferred: int = Field(
        default=0,
        ge=0,
        description="Data volume in bytes"
    )
    timestamp: str = Field(
        default_factory=get_current_timestamp,
        description="ISO8601 UTC timestamp"
    )
    log_type: LogType = Field(
        ...,
        description="Source log category"
    )
    severity_numeric: int = Field(
        default=2,
        ge=0,
        le=10,
        description="Numeric severity for ML (0-10)"
    )
    raw_payload: Dict[str, Any] = Field(
        default_factory=dict,
        description="Original log data for audit/RAG retrieval"
    )
    
    @field_validator("source_ip", "dest_ip", mode="before")
    @classmethod
    def validate_and_normalize_ip(cls, v: Optional[str]) -> Optional[str]:
        """Validate and normalize IP addresses."""
        if v is None:
            return None
        v = str(v).strip()
        if not validate_ip_address(v):
            raise ValueError(f"Invalid IP address: {v}")
        return normalize_ip_address(v)
    
    def to_kafka_message(self) -> bytes:
        """Serialize to JSON bytes for Kafka production."""
        return self.model_dump_json().encode("utf-8")


class FirewallLog(BaseModel):
    """
    Firewall log schema following common firewall log formats.
    
    Captures network perimeter events critical for:
    - Detecting port scans and reconnaissance
    - Identifying blocked attack attempts
    - Measuring traffic patterns for anomaly baselines
    
    Compatible with: CICIDS2017, Cisco ASA, pfSense, iptables logs
    """
    
    model_config = ConfigDict(
        str_strip_whitespace=True,
        extra="allow",  # Allow additional fields for raw payload
        json_schema_extra={
            "example": {
                "src_ip": "192.168.1.100",
                "dst_ip": "10.0.0.1",
                "port": 443,
                "action": "allow",
                "packet_count": 10,
                "bytes": 2048,
                "protocol": "TCP",
                "timestamp": "2024-01-15T10:30:00Z"
            }
        }
    )
    
    src_ip: str = Field(
        ...,
        alias="source_ip",
        description="Source IP address of the connection"
    )
    dst_ip: str = Field(
        ...,
        alias="dest_ip",
        description="Destination IP address"
    )
    port: int = Field(
        ...,
        alias="dst_port",
        ge=1,
        le=65535,
        description="Destination port number"
    )
    action: str = Field(
        default="allow",
        description="Firewall action (allow, deny, drop, reject)"
    )
    packet_count: int = Field(
        default=1,
        ge=0,
        description="Number of packets in flow"
    )
    bytes: int = Field(
        default=0,
        ge=0,
        alias="byte_count",
        description="Total bytes transferred"
    )
    protocol: str = Field(
        default="TCP",
        description="Network protocol"
    )
    timestamp: Optional[str] = Field(
        default=None,
        description="Event timestamp"
    )
    
    @field_validator("src_ip", "dst_ip", mode="before")
    @classmethod
    def validate_ip(cls, v: str) -> str:
        """Validate IP address format."""
        v = str(v).strip()
        if not validate_ip_address(v):
            raise ValueError(f"Invalid IP address: {v}")
        return v
    
    @field_validator("action", mode="before")
    @classmethod
    def normalize_action(cls, v: str) -> str:
        """Normalize firewall action to standard values."""
        action_map = {
            "permit": "allow",
            "accept": "allow",
            "allowed": "allow",
            "pass": "allow",
            "block": "deny",
            "blocked": "deny",
            "denied": "deny",
            "dropped": "drop",
            "rejected": "reject",
        }
        return action_map.get(v.lower().strip(), v.lower().strip())
    
    @field_validator("protocol", mode="before")
    @classmethod
    def normalize_protocol(cls, v: str) -> str:
        """Normalize protocol to uppercase."""
        return str(v).upper().strip()
    
    def normalize(self) -> UnifiedLog:
        """
        Transform FirewallLog to UnifiedLog format.
        
        This normalization:
        - Standardizes IP format
        - Converts timestamp to ISO8601 UTC
        - Maps action to standard enum
        - Preserves raw data for RAG retrieval
        
        Returns:
            UnifiedLog: Normalized log entry
        """
        raw_data = self.model_dump(by_alias=False, exclude_none=True)
        
        return UnifiedLog(
            source_ip=normalize_ip_address(self.src_ip) or self.src_ip,
            dest_ip=normalize_ip_address(self.dst_ip),
            port=self.port,
            protocol=self.protocol,
            action=self.action,
            bytes_transferred=self.bytes,
            timestamp=normalize_timestamp(self.timestamp) if self.timestamp else get_current_timestamp(),
            log_type=LogType.FIREWALL,
            severity_numeric=2 if self.action == "allow" else 5,
            raw_payload=raw_data
        )


class WebLog(BaseModel):
    """
    Web server access log schema following Combined Log Format.
    
    Captures HTTP/HTTPS request events critical for:
    - Detecting SQL injection, XSS attempts
    - Identifying web scraping and credential stuffing
    - Analyzing user behavior patterns
    
    Compatible with: Apache, Nginx, IIS, application logs
    """
    
    model_config = ConfigDict(
        str_strip_whitespace=True,
        extra="allow",
        json_schema_extra={
            "example": {
                "src_ip": "192.168.1.100",
                "url": "/api/login",
                "method": "POST",
                "status_code": 200,
                "user_agent": "Mozilla/5.0",
                "response_time": 150,
                "timestamp": "2024-01-15T10:30:00Z"
            }
        }
    )
    
    src_ip: str = Field(
        ...,
        alias="client_ip",
        description="Client IP address"
    )
    url: str = Field(
        ...,
        alias="request_uri",
        max_length=2048,
        description="Request URL/URI"
    )
    method: str = Field(
        default="GET",
        alias="http_method",
        description="HTTP method"
    )
    status_code: int = Field(
        ...,
        alias="response_code",
        ge=100,
        le=599,
        description="HTTP response status code"
    )
    user_agent: Optional[str] = Field(
        default=None,
        max_length=500,
        description="Client user agent string"
    )
    response_time: Optional[int] = Field(
        default=None,
        alias="response_time_ms",
        ge=0,
        description="Response time in milliseconds"
    )
    referrer: Optional[str] = Field(
        default=None,
        alias="referer",
        max_length=2048,
        description="HTTP Referer header"
    )
    bytes_sent: int = Field(
        default=0,
        ge=0,
        description="Response body size in bytes"
    )
    timestamp: Optional[str] = Field(
        default=None,
        description="Request timestamp"
    )
    
    @field_validator("src_ip", mode="before")
    @classmethod
    def validate_ip(cls, v: str) -> str:
        """Validate IP address format."""
        v = str(v).strip()
        if not validate_ip_address(v):
            raise ValueError(f"Invalid IP address: {v}")
        return v
    
    @field_validator("method", mode="before")
    @classmethod
    def normalize_method(cls, v: str) -> str:
        """Normalize HTTP method to uppercase."""
        return str(v).upper().strip()
    
    @field_validator("url", mode="before")
    @classmethod
    def sanitize_url(cls, v: str) -> str:
        """Sanitize URL to prevent injection."""
        return sanitize_string(str(v), max_length=2048)
    
    def normalize(self) -> UnifiedLog:
        """
        Transform WebLog to UnifiedLog format.
        
        Maps HTTP semantics to unified schema:
        - Status codes determine severity
        - Method + URL form the action
        - Response size becomes bytes_transferred
        
        Returns:
            UnifiedLog: Normalized log entry
        """
        raw_data = self.model_dump(by_alias=False, exclude_none=True)
        
        # Determine severity from status code
        if self.status_code < 400:
            severity = 2
        elif self.status_code < 500:
            severity = 5
        else:
            severity = 7
        
        return UnifiedLog(
            source_ip=normalize_ip_address(self.src_ip) or self.src_ip,
            dest_ip=None,  # Web logs typically don't have dest_ip
            port=443 if "https" in self.url.lower() else 80,
            protocol="HTTP",
            action=f"{self.method} {self.url[:100]}",
            bytes_transferred=self.bytes_sent,
            timestamp=normalize_timestamp(self.timestamp) if self.timestamp else get_current_timestamp(),
            log_type=LogType.WEB,
            severity_numeric=severity,
            raw_payload=raw_data
        )


class SystemLog(BaseModel):
    """
    System/OS event log schema following syslog conventions.
    
    Captures operating system events critical for:
    - Detecting privilege escalation
    - Identifying malware execution
    - Monitoring authentication events
    
    Compatible with: Windows Event Log, Linux syslog, auditd
    """
    
    model_config = ConfigDict(
        str_strip_whitespace=True,
        extra="allow",
        json_schema_extra={
            "example": {
                "hostname": "web-server-01",
                "event_id": "4625",
                "severity": "warning",
                "message": "Failed login attempt",
                "timestamp": "2024-01-15T10:30:00Z",
                "source_ip": "192.168.1.100"
            }
        }
    )
    
    hostname: str = Field(
        ...,
        max_length=255,
        description="Source hostname"
    )
    event_id: str = Field(
        ...,
        alias="event_code",
        max_length=50,
        description="Event identifier/code"
    )
    severity: str = Field(
        default="info",
        description="Event severity level"
    )
    message: str = Field(
        ...,
        max_length=4096,
        description="Event message/description"
    )
    timestamp: Optional[str] = Field(
        default=None,
        description="Event timestamp"
    )
    source_ip: Optional[str] = Field(
        default=None,
        description="Associated source IP (if applicable)"
    )
    process_name: Optional[str] = Field(
        default=None,
        max_length=255,
        description="Process that generated event"
    )
    user: Optional[str] = Field(
        default=None,
        max_length=255,
        description="User associated with event"
    )
    
    @field_validator("source_ip", mode="before")
    @classmethod
    def validate_ip_optional(cls, v: Optional[str]) -> Optional[str]:
        """Validate IP address if provided."""
        if v is None or v == "":
            return None
        v = str(v).strip()
        if not validate_ip_address(v):
            return None  # Don't fail on invalid IP, just nullify
        return v
    
    @field_validator("severity", mode="before")
    @classmethod
    def normalize_severity(cls, v: str) -> str:
        """Normalize severity to standard values."""
        return str(v).lower().strip()
    
    @field_validator("message", mode="before")
    @classmethod
    def sanitize_message(cls, v: str) -> str:
        """Sanitize message content."""
        return sanitize_string(str(v), max_length=4096)
    
    def normalize(self) -> UnifiedLog:
        """
        Transform SystemLog to UnifiedLog format.
        
        Maps system event semantics:
        - Event ID becomes part of action
        - Severity string converts to numeric
        - Hostname used as fallback IP
        
        Returns:
            UnifiedLog: Normalized log entry
        """
        raw_data = self.model_dump(by_alias=False, exclude_none=True)
        
        # Use source_ip if available, otherwise create placeholder
        src_ip = self.source_ip
        if not src_ip or not validate_ip_address(src_ip):
            src_ip = "127.0.0.1"  # Local event placeholder
        
        return UnifiedLog(
            source_ip=normalize_ip_address(src_ip) or src_ip,
            dest_ip=None,
            port=None,
            protocol=None,
            action=f"EVENT:{self.event_id} - {self.message[:100]}",
            bytes_transferred=len(self.message.encode("utf-8")),
            timestamp=normalize_timestamp(self.timestamp) if self.timestamp else get_current_timestamp(),
            log_type=LogType.SYSTEM,
            severity_numeric=severity_to_numeric(self.severity),
            raw_payload=raw_data
        )


class FlowLog(BaseModel):
    """
    Network flow/session log schema following NetFlow/IPFIX conventions.
    
    Captures aggregated network flow data critical for:
    - Detecting C2 beaconing patterns
    - Identifying data exfiltration
    - Measuring network baseline behavior
    
    Compatible with: NetFlow, IPFIX, sFlow, Zeek conn.log
    """
    
    model_config = ConfigDict(
        str_strip_whitespace=True,
        extra="allow",
        json_schema_extra={
            "example": {
                "src_ip": "192.168.1.100",
                "dst_ip": "10.0.0.1",
                "session_duration": 3600,
                "byte_delta": 102400,
                "connection_count": 50,
                "protocol": "TCP",
                "dst_port": 443,
                "timestamp": "2024-01-15T10:30:00Z"
            }
        }
    )
    
    src_ip: str = Field(
        ...,
        alias="source_ip",
        description="Source IP address"
    )
    dst_ip: str = Field(
        ...,
        alias="dest_ip",
        description="Destination IP address"
    )
    session_duration: float = Field(
        default=0.0,
        alias="duration",
        ge=0,
        description="Session duration in seconds"
    )
    byte_delta: int = Field(
        default=0,
        alias="total_bytes",
        ge=0,
        description="Total bytes transferred in session"
    )
    connection_count: int = Field(
        default=1,
        alias="conn_count",
        ge=1,
        description="Number of connections in flow"
    )
    protocol: str = Field(
        default="TCP",
        description="Network protocol"
    )
    dst_port: Optional[int] = Field(
        default=None,
        alias="dest_port",
        ge=1,
        le=65535,
        description="Destination port"
    )
    src_port: Optional[int] = Field(
        default=None,
        alias="source_port",
        ge=1,
        le=65535,
        description="Source port"
    )
    packets_sent: int = Field(
        default=0,
        ge=0,
        description="Packets sent from source"
    )
    packets_received: int = Field(
        default=0,
        ge=0,
        description="Packets received at source"
    )
    timestamp: Optional[str] = Field(
        default=None,
        description="Flow start timestamp"
    )
    
    @field_validator("src_ip", "dst_ip", mode="before")
    @classmethod
    def validate_ip(cls, v: str) -> str:
        """Validate IP address format."""
        v = str(v).strip()
        if not validate_ip_address(v):
            raise ValueError(f"Invalid IP address: {v}")
        return v
    
    @field_validator("protocol", mode="before")
    @classmethod
    def normalize_protocol(cls, v: str) -> str:
        """Normalize protocol to uppercase."""
        return str(v).upper().strip()
    
    def normalize(self) -> UnifiedLog:
        """
        Transform FlowLog to UnifiedLog format.
        
        Maps flow semantics:
        - Duration and bytes indicate session characteristics
        - Connection count suggests persistence
        - Both IPs are preserved
        
        Returns:
            UnifiedLog: Normalized log entry
        """
        raw_data = self.model_dump(by_alias=False, exclude_none=True)
        
        # Determine severity based on flow characteristics
        # High duration + high bytes = potential exfiltration
        severity = 2
        if self.session_duration > 3600 and self.byte_delta > 1_000_000:
            severity = 5
        if self.connection_count > 100:
            severity = 6
        
        return UnifiedLog(
            source_ip=normalize_ip_address(self.src_ip) or self.src_ip,
            dest_ip=normalize_ip_address(self.dst_ip),
            port=self.dst_port,
            protocol=self.protocol,
            action=f"FLOW: {self.connection_count} conns, {self.session_duration:.1f}s",
            bytes_transferred=self.byte_delta,
            timestamp=normalize_timestamp(self.timestamp) if self.timestamp else get_current_timestamp(),
            log_type=LogType.FLOW,
            severity_numeric=severity,
            raw_payload=raw_data
        )


# Response models for API endpoints
class IngestionResponse(BaseModel):
    """Response model for successful log ingestion."""
    
    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "status": "accepted",
                "event_id": "550e8400-e29b-41d4-a716-446655440000",
                "message": "Log queued for processing"
            }
        }
    )
    
    status: str = Field(
        default="accepted",
        description="Ingestion status"
    )
    event_id: str = Field(
        ...,
        description="Unique event identifier for tracking"
    )
    message: str = Field(
        default="Log queued for processing",
        description="Status message"
    )


class HealthResponse(BaseModel):
    """Response model for health check endpoint."""
    
    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "status": "healthy",
                "api": "up",
                "kafka": "connected",
                "version": "1.0.0"
            }
        }
    )
    
    status: str = Field(
        ...,
        description="Overall health status"
    )
    api: str = Field(
        default="up",
        description="API status"
    )
    kafka: str = Field(
        ...,
        description="Kafka connection status"
    )
    version: str = Field(
        ...,
        description="API version"
    )


class MetricsResponse(BaseModel):
    """Response model for metrics endpoint."""
    
    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "logs_received": 1000,
                "logs_sent": 995,
                "logs_failed": 5,
                "logs_buffered": 0,
                "kafka_connected": True
            }
        }
    )
    
    logs_received: int = Field(
        default=0,
        description="Total logs received"
    )
    logs_sent: int = Field(
        default=0,
        description="Logs successfully sent to Kafka"
    )
    logs_failed: int = Field(
        default=0,
        description="Logs that failed to send"
    )
    logs_buffered: int = Field(
        default=0,
        description="Logs currently in memory buffer"
    )
    kafka_connected: bool = Field(
        default=False,
        description="Kafka connection status"
    )


class ErrorResponse(BaseModel):
    """Response model for error responses."""
    
    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "error": "Validation Error",
                "detail": "Invalid IP address format",
                "event_id": None
            }
        }
    )
    
    error: str = Field(
        ...,
        description="Error type"
    )
    detail: str = Field(
        ...,
        description="Error details"
    )
    event_id: Optional[str] = Field(
        default=None,
        description="Event ID if available"
    )
