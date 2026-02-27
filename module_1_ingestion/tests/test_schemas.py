"""
Unit Tests for Pydantic Schema Validation.

Tests cover:
- Valid log creation for all types
- IP address validation
- Timestamp normalization
- Normalization to UnifiedLog
- Error handling for invalid data

Run with: pytest tests/test_schemas.py -v
"""

import pytest
from pydantic import ValidationError

import sys
from pathlib import Path

# Add app to path for imports
sys.path.insert(0, str(Path(__file__).parent.parent))

from app.schemas import (
    FirewallLog,
    WebLog,
    SystemLog,
    FlowLog,
    UnifiedLog,
    LogType,
    IngestionResponse,
    HealthResponse,
)
from app.utils import (
    validate_ip_address,
    normalize_ip_address,
    normalize_timestamp,
    severity_to_numeric,
    categorize_port,
)


class TestFirewallLog:
    """Tests for FirewallLog schema."""
    
    def test_valid_firewall_log(self):
        """Test valid firewall log creation."""
        log = FirewallLog(
            src_ip="192.168.1.100",
            dst_ip="10.0.0.1",
            port=443,
            action="allow",
            packet_count=10,
            bytes=2048,
            protocol="TCP",
        )
        assert log.src_ip == "192.168.1.100"
        assert log.dst_ip == "10.0.0.1"
        assert log.port == 443
        assert log.action == "allow"
    
    def test_firewall_log_with_aliases(self):
        """Test firewall log with alias field names."""
        log = FirewallLog(
            source_ip="192.168.1.100",
            dest_ip="10.0.0.1",
            dst_port=80,
            byte_count=1024,
        )
        assert log.src_ip == "192.168.1.100"
        assert log.bytes == 1024
    
    def test_firewall_log_action_normalization(self):
        """Test action value normalization."""
        # Test various action formats
        assert FirewallLog(
            src_ip="192.168.1.1",
            dst_ip="10.0.0.1",
            port=80,
            action="PERMIT"
        ).action == "allow"
        
        assert FirewallLog(
            src_ip="192.168.1.1",
            dst_ip="10.0.0.1",
            port=80,
            action="BLOCK"
        ).action == "deny"
        
        assert FirewallLog(
            src_ip="192.168.1.1",
            dst_ip="10.0.0.1",
            port=80,
            action="DROPPED"
        ).action == "drop"
    
    def test_firewall_log_invalid_ip(self):
        """Test rejection of invalid IP addresses."""
        with pytest.raises(ValidationError) as exc_info:
            FirewallLog(
                src_ip="not-an-ip",
                dst_ip="10.0.0.1",
                port=80,
            )
        assert "Invalid IP address" in str(exc_info.value)
    
    def test_firewall_log_invalid_port(self):
        """Test rejection of invalid port numbers."""
        with pytest.raises(ValidationError):
            FirewallLog(
                src_ip="192.168.1.1",
                dst_ip="10.0.0.1",
                port=70000,  # Invalid: > 65535
            )
    
    def test_firewall_log_normalize(self):
        """Test normalization to UnifiedLog."""
        log = FirewallLog(
            src_ip="192.168.1.100",
            dst_ip="10.0.0.1",
            port=443,
            action="deny",
            bytes=4096,
            protocol="TCP",
            timestamp="2024-01-15T10:30:00Z",
        )
        
        unified = log.normalize()
        
        assert isinstance(unified, UnifiedLog)
        assert unified.source_ip == "192.168.1.100"
        assert unified.dest_ip == "10.0.0.1"
        assert unified.port == 443
        assert unified.log_type == LogType.FIREWALL
        assert unified.bytes_transferred == 4096
        assert unified.action == "deny"
        assert unified.severity_numeric == 5  # Deny should have higher severity


class TestWebLog:
    """Tests for WebLog schema."""
    
    def test_valid_web_log(self):
        """Test valid web log creation."""
        log = WebLog(
            src_ip="203.0.113.50",
            url="/api/login",
            method="POST",
            status_code=200,
            user_agent="Mozilla/5.0",
            response_time=150,
        )
        assert log.src_ip == "203.0.113.50"
        assert log.url == "/api/login"
        assert log.method == "POST"
        assert log.status_code == 200
    
    def test_web_log_method_normalization(self):
        """Test HTTP method normalization to uppercase."""
        log = WebLog(
            src_ip="192.168.1.1",
            url="/test",
            method="get",
            status_code=200,
        )
        assert log.method == "GET"
    
    def test_web_log_normalize_severity(self):
        """Test severity calculation based on status code."""
        # 2xx should be low severity
        log_200 = WebLog(
            src_ip="192.168.1.1",
            url="/test",
            status_code=200,
        )
        assert log_200.normalize().severity_numeric == 2
        
        # 4xx should be medium severity
        log_404 = WebLog(
            src_ip="192.168.1.1",
            url="/test",
            status_code=404,
        )
        assert log_404.normalize().severity_numeric == 5
        
        # 5xx should be high severity
        log_500 = WebLog(
            src_ip="192.168.1.1",
            url="/test",
            status_code=500,
        )
        assert log_500.normalize().severity_numeric == 7
    
    def test_web_log_invalid_status_code(self):
        """Test rejection of invalid status codes."""
        with pytest.raises(ValidationError):
            WebLog(
                src_ip="192.168.1.1",
                url="/test",
                status_code=99,  # Invalid: < 100
            )
        
        with pytest.raises(ValidationError):
            WebLog(
                src_ip="192.168.1.1",
                url="/test",
                status_code=600,  # Invalid: > 599
            )


class TestSystemLog:
    """Tests for SystemLog schema."""
    
    def test_valid_system_log(self):
        """Test valid system log creation."""
        log = SystemLog(
            hostname="web-server-01",
            event_id="4625",
            severity="warning",
            message="Failed login attempt",
            source_ip="192.168.1.100",
        )
        assert log.hostname == "web-server-01"
        assert log.event_id == "4625"
        assert log.severity == "warning"
    
    def test_system_log_optional_ip(self):
        """Test system log with missing source IP."""
        log = SystemLog(
            hostname="server-01",
            event_id="1234",
            message="System event",
        )
        assert log.source_ip is None
        
        # Normalization should use fallback IP
        unified = log.normalize()
        assert unified.source_ip == "127.0.0.1"
    
    def test_system_log_severity_normalization(self):
        """Test severity string normalization."""
        log = SystemLog(
            hostname="server-01",
            event_id="1234",
            severity="WARNING",  # Uppercase
            message="Test",
        )
        assert log.severity == "warning"
    
    def test_system_log_normalize_severity_numeric(self):
        """Test severity conversion to numeric."""
        test_cases = [
            ("debug", 1),
            ("info", 2),
            ("warning", 5),
            ("error", 6),
            ("critical", 8),
        ]
        
        for severity_str, expected_numeric in test_cases:
            log = SystemLog(
                hostname="server-01",
                event_id="1234",
                severity=severity_str,
                message="Test",
                source_ip="192.168.1.1",
            )
            unified = log.normalize()
            assert unified.severity_numeric == expected_numeric, \
                f"Expected {expected_numeric} for '{severity_str}', got {unified.severity_numeric}"


class TestFlowLog:
    """Tests for FlowLog schema."""
    
    def test_valid_flow_log(self):
        """Test valid flow log creation."""
        log = FlowLog(
            src_ip="192.168.1.100",
            dst_ip="10.0.0.1",
            session_duration=3600,
            byte_delta=102400,
            connection_count=50,
            protocol="TCP",
            dst_port=443,
        )
        assert log.src_ip == "192.168.1.100"
        assert log.session_duration == 3600
        assert log.byte_delta == 102400
    
    def test_flow_log_normalize_severity(self):
        """Test severity based on flow characteristics."""
        # Normal flow - low severity
        normal = FlowLog(
            src_ip="192.168.1.1",
            dst_ip="10.0.0.1",
            session_duration=60,
            byte_delta=1000,
            connection_count=5,
        )
        assert normal.normalize().severity_numeric == 2
        
        # High duration + high bytes - potential exfiltration
        suspicious = FlowLog(
            src_ip="192.168.1.1",
            dst_ip="10.0.0.1",
            session_duration=7200,  # > 3600
            byte_delta=2_000_000,   # > 1_000_000
            connection_count=10,
        )
        assert suspicious.normalize().severity_numeric == 5
        
        # High connection count - potential C2
        high_conn = FlowLog(
            src_ip="192.168.1.1",
            dst_ip="10.0.0.1",
            session_duration=100,
            byte_delta=1000,
            connection_count=150,  # > 100
        )
        assert high_conn.normalize().severity_numeric == 6


class TestUnifiedLog:
    """Tests for UnifiedLog schema."""
    
    def test_unified_log_creation(self):
        """Test direct UnifiedLog creation."""
        log = UnifiedLog(
            source_ip="192.168.1.100",
            log_type=LogType.FIREWALL,
        )
        assert log.source_ip == "192.168.1.100"
        assert log.event_id is not None  # Auto-generated
        assert log.timestamp is not None  # Auto-generated
    
    def test_unified_log_ip_normalization(self):
        """Test IP normalization in UnifiedLog."""
        # IPv4-mapped IPv6 should be normalized
        log = UnifiedLog(
            source_ip="::ffff:192.168.1.100",
            log_type=LogType.WEB,
        )
        # Should be converted to IPv4
        assert log.source_ip == "192.168.1.100"
    
    def test_unified_log_to_kafka_message(self):
        """Test serialization to Kafka message."""
        log = UnifiedLog(
            source_ip="192.168.1.100",
            log_type=LogType.SYSTEM,
            action="login",
        )
        
        message = log.to_kafka_message()
        
        assert isinstance(message, bytes)
        assert b"192.168.1.100" in message
        assert b"system" in message
    
    def test_unified_log_raw_payload(self):
        """Test raw payload preservation."""
        raw = {"custom_field": "custom_value", "nested": {"key": "value"}}
        log = UnifiedLog(
            source_ip="192.168.1.1",
            log_type=LogType.FLOW,
            raw_payload=raw,
        )
        assert log.raw_payload == raw


class TestUtilityFunctions:
    """Tests for utility functions."""
    
    def test_validate_ip_address(self):
        """Test IP address validation."""
        # Valid IPs
        assert validate_ip_address("192.168.1.1") is True
        assert validate_ip_address("10.0.0.1") is True
        assert validate_ip_address("::1") is True
        assert validate_ip_address("2001:db8::1") is True
        
        # Invalid IPs
        assert validate_ip_address("not-an-ip") is False
        assert validate_ip_address("256.1.1.1") is False
        assert validate_ip_address("") is False
    
    def test_normalize_ip_address(self):
        """Test IP address normalization."""
        assert normalize_ip_address("192.168.1.1") == "192.168.1.1"
        assert normalize_ip_address("::1") == "::1"
        # IPv4-mapped IPv6
        assert normalize_ip_address("::ffff:192.168.1.1") == "192.168.1.1"
    
    def test_normalize_timestamp(self):
        """Test timestamp normalization."""
        # Unix epoch
        result = normalize_timestamp("1705315800")
        assert "2024-01-15" in result
        
        # ISO8601
        result = normalize_timestamp("2024-01-15T10:30:00Z")
        assert "2024-01-15" in result
        
        # Space-separated
        result = normalize_timestamp("2024-01-15 10:30:00")
        assert "2024-01-15" in result
    
    def test_severity_to_numeric(self):
        """Test severity string to numeric conversion."""
        assert severity_to_numeric("debug") == 1
        assert severity_to_numeric("INFO") == 2
        assert severity_to_numeric("warning") == 5
        assert severity_to_numeric("ERROR") == 6
        assert severity_to_numeric("critical") == 8
        assert severity_to_numeric("emergency") == 10
    
    def test_categorize_port(self):
        """Test port categorization."""
        assert categorize_port(22) == "well-known"
        assert categorize_port(80) == "well-known"
        assert categorize_port(443) == "well-known"
        assert categorize_port(8080) == "registered"
        assert categorize_port(3306) == "registered"
        assert categorize_port(50000) == "dynamic"


class TestResponseModels:
    """Tests for API response models."""
    
    def test_ingestion_response(self):
        """Test IngestionResponse model."""
        response = IngestionResponse(
            status="accepted",
            event_id="test-uuid",
            message="Log queued",
        )
        assert response.status == "accepted"
        assert response.event_id == "test-uuid"
    
    def test_health_response(self):
        """Test HealthResponse model."""
        response = HealthResponse(
            status="healthy",
            api="up",
            kafka="connected",
            version="1.0.0",
        )
        assert response.status == "healthy"
        assert response.kafka == "connected"


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
