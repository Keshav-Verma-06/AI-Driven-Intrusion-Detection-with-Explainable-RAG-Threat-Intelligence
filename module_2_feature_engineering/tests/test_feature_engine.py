"""
Unit tests for the Feature Engineering module.

Tests cover:
- EventData parsing
- IPSessionState management
- Feature computation accuracy
- Edge cases (cold start, memory limits)
"""

import pytest
import time
from datetime import datetime, timezone
from typing import Dict, Any

# Add parent directory to path for imports
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent))

from app.stream_processor import (
    EventData,
    IPSessionState,
    FeatureEngine,
    FeatureVector
)


class TestEventData:
    """Tests for EventData parsing."""
    
    def test_parse_valid_message(self):
        """Test parsing a valid Kafka message."""
        message = {
            "event_id": "test-123",
            "source_ip": "192.168.1.100",
            "dest_ip": "10.0.0.1",
            "port": 443,
            "protocol": "TCP",
            "action": "allow",
            "bytes_transferred": 1024,
            "timestamp": "2024-01-15T10:30:00Z",
            "log_type": "firewall",
            "severity_numeric": 3
        }
        
        event = EventData.from_kafka_message(message)
        
        assert event.source_ip == "192.168.1.100"
        assert event.dest_ip == "10.0.0.1"
        assert event.port == 443
        assert event.protocol == "TCP"
        assert event.action == "allow"
        assert event.bytes_transferred == 1024
        assert event.log_type == "firewall"
        assert event.severity == 3
    
    def test_parse_minimal_message(self):
        """Test parsing a message with minimal fields."""
        message = {
            "source_ip": "192.168.1.100",
            "timestamp": "2024-01-15T10:30:00Z"
        }
        
        event = EventData.from_kafka_message(message)
        
        assert event.source_ip == "192.168.1.100"
        assert event.dest_ip is None
        assert event.port is None
        assert event.bytes_transferred == 0
    
    def test_parse_missing_timestamp(self):
        """Test that missing timestamp defaults to current time."""
        message = {"source_ip": "192.168.1.100"}
        
        before = time.time()
        event = EventData.from_kafka_message(message)
        after = time.time()
        
        assert before <= event.timestamp <= after


class TestIPSessionState:
    """Tests for IP session state management."""
    
    def test_add_event(self):
        """Test adding events to session state."""
        session = IPSessionState()
        event = EventData(
            timestamp=time.time(),
            source_ip="192.168.1.100",
            dest_ip="10.0.0.1",
            port=443,
            protocol="TCP",
            action="allow",
            bytes_transferred=1024,
            log_type="firewall",
            severity=3
        )
        
        session.add_event(event)
        
        assert session.event_count == 1
        assert len(session.timestamps) == 1
        assert 443 in session.ports
        assert "10.0.0.1" in session.dest_ips
    
    def test_memory_limit(self):
        """Test that memory limits are enforced."""
        session = IPSessionState()
        max_events = 100
        
        # Add more events than the limit
        for i in range(max_events + 50):
            event = EventData(
                timestamp=time.time() + i,
                source_ip="192.168.1.100",
                dest_ip="10.0.0.1",
                port=443,
                protocol="TCP",
                action="allow",
                bytes_transferred=1024,
                log_type="firewall",
                severity=3
            )
            session.add_event(event, max_events=max_events)
        
        # Should have trimmed to half when limit was hit
        assert len(session.timestamps) <= max_events
    
    def test_unique_ports(self):
        """Test unique port tracking."""
        session = IPSessionState()
        
        for port in [80, 443, 22, 443, 80, 8080]:
            event = EventData(
                timestamp=time.time(),
                source_ip="192.168.1.100",
                dest_ip="10.0.0.1",
                port=port,
                protocol="TCP",
                action="allow",
                bytes_transferred=100,
                log_type="firewall",
                severity=2
            )
            session.add_event(event)
        
        # Should have 4 unique ports: 80, 443, 22, 8080
        assert len(session.ports) == 4


class TestFeatureEngine:
    """Tests for feature computation."""
    
    def create_events(self, count: int, source_ip: str, **kwargs) -> list:
        """Helper to create test events."""
        events = []
        base_time = time.time()
        
        for i in range(count):
            event = EventData(
                timestamp=base_time + i * 0.1,  # 100ms apart
                source_ip=source_ip,
                dest_ip=kwargs.get("dest_ip", "10.0.0.1"),
                port=kwargs.get("port", 443) if not kwargs.get("random_ports") else (i % 100) + 1,
                protocol=kwargs.get("protocol", "TCP"),
                action=kwargs.get("action", "allow"),
                bytes_transferred=kwargs.get("bytes", 1000),
                log_type=kwargs.get("log_type", "firewall"),
                severity=kwargs.get("severity", 2)
            )
            events.append(event)
        
        return events
    
    def test_compute_features_cold_start(self):
        """Test that cold start (few events) doesn't compute features."""
        engine = FeatureEngine(window_size_sec=60, min_events=5)
        
        # Add only 3 events
        for event in self.create_events(3, "192.168.1.100"):
            engine.add_event(event)
        
        features = engine.compute_features()
        
        # Should not compute features for IPs with < 5 events
        assert len(features) == 0
    
    def test_compute_features_basic(self):
        """Test basic feature computation."""
        engine = FeatureEngine(window_size_sec=60, min_events=5)
        
        # Add 10 events
        for event in self.create_events(10, "192.168.1.100"):
            engine.add_event(event)
        
        features = engine.compute_features()
        
        assert len(features) == 1
        feature = features[0]
        
        assert feature.source_ip == "192.168.1.100"
        assert feature.conn_rate > 0
        assert feature.byte_rate > 0
        assert feature.event_count == 10
    
    def test_port_scan_detection(self):
        """Test that port scanning produces high port entropy."""
        engine = FeatureEngine(window_size_sec=60, min_events=5)
        
        # Simulate port scan: same source, many different ports
        events = self.create_events(50, "10.0.0.66", random_ports=True)
        for event in events:
            engine.add_event(event)
        
        features = engine.compute_features()
        
        assert len(features) == 1
        feature = features[0]
        
        # Port entropy should be high (log2(50) ≈ 5.6)
        assert feature.port_entropy > 4.0
    
    def test_brute_force_detection(self):
        """Test that brute force produces high error ratio."""
        engine = FeatureEngine(window_size_sec=60, min_events=5)
        
        # Simulate brute force: mostly denied actions
        base_time = time.time()
        for i in range(20):
            action = "deny" if i < 18 else "allow"  # 90% failures
            event = EventData(
                timestamp=base_time + i * 0.1,
                source_ip="10.0.0.99",
                dest_ip="192.168.1.5",
                port=22,
                protocol="TCP",
                action=action,
                bytes_transferred=100,
                log_type="firewall",
                severity=4
            )
            engine.add_event(event)
        
        features = engine.compute_features()
        
        assert len(features) == 1
        feature = features[0]
        
        # Error ratio should be high (0.9)
        assert feature.error_ratio >= 0.8
    
    def test_cleanup_stale_sessions(self):
        """Test that stale sessions are cleaned up."""
        engine = FeatureEngine(
            window_size_sec=60,
            min_events=3,
            cleanup_timeout_sec=1  # 1 second timeout for testing
        )
        
        # Add old events
        old_time = time.time() - 10  # 10 seconds ago
        for i in range(5):
            event = EventData(
                timestamp=old_time + i * 0.1,
                source_ip="192.168.1.100",
                dest_ip="10.0.0.1",
                port=443,
                protocol="TCP",
                action="allow",
                bytes_transferred=1000,
                log_type="firewall",
                severity=2
            )
            engine.add_event(event)
            # Manually set last_seen to old time
            engine.state["192.168.1.100"].last_seen = old_time
        
        assert len(engine.state) == 1
        
        # Cleanup should remove the stale session
        removed = engine.cleanup_stale_sessions()
        
        assert removed == 1
        assert len(engine.state) == 0


class TestFeatureVector:
    """Tests for FeatureVector dataclass."""
    
    def test_to_dict(self):
        """Test conversion to dictionary."""
        feature = FeatureVector(
            source_ip="192.168.1.100",
            timestamp="2024-01-15T10:30:00Z",
            conn_rate=5.5,
            byte_rate=10000.0,
            port_entropy=2.5,
            error_ratio=0.1,
            avg_packet_size=500.0,
            flow_duration_variance=0.05,
            unique_dest_count=3,
            severity_mean=2.5,
            event_count=50,
            window_duration_sec=60.0
        )
        
        d = feature.to_dict()
        
        assert d["source_ip"] == "192.168.1.100"
        assert d["conn_rate"] == 5.5
        assert d["port_entropy"] == 2.5
        assert "timestamp" in d


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
