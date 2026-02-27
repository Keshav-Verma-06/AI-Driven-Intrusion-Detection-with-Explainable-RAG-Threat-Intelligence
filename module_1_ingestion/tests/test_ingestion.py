"""
Integration Tests for API Endpoints.

Tests cover:
- Endpoint availability
- Request validation
- Response formats
- Error handling

Note: These tests use FastAPI TestClient to test without Kafka.
For full integration tests with Kafka, use docker-compose.

Run with: pytest tests/test_ingestion.py -v
"""

import pytest
from unittest.mock import AsyncMock, patch, MagicMock
import sys
from pathlib import Path

# Add app to path for imports
sys.path.insert(0, str(Path(__file__).parent.parent))

from fastapi.testclient import TestClient


# Mock Kafka producer before importing app
@pytest.fixture(autouse=True)
def mock_kafka():
    """Mock Kafka producer for all tests."""
    with patch("app.kafka_producer.AIOKafkaProducer") as mock:
        mock_instance = MagicMock()
        mock_instance.start = AsyncMock()
        mock_instance.stop = AsyncMock()
        mock_instance.send_and_wait = AsyncMock()
        mock.return_value = mock_instance
        yield mock


@pytest.fixture
def client(mock_kafka):
    """Create test client with mocked Kafka."""
    # Import app after mocking
    from app.main import app
    from app.kafka_producer import get_kafka_producer
    
    # Mock the producer service
    producer = get_kafka_producer()
    producer._is_connected = True
    
    with TestClient(app) as client:
        yield client


class TestHealthEndpoints:
    """Tests for health and metrics endpoints."""
    
    def test_root_endpoint(self, client):
        """Test root endpoint returns API info."""
        response = client.get("/")
        assert response.status_code == 200
        data = response.json()
        assert "name" in data
        assert "version" in data
        assert "docs_url" in data
    
    def test_health_endpoint(self, client):
        """Test health check endpoint."""
        response = client.get("/health")
        assert response.status_code == 200
        data = response.json()
        assert "status" in data
        assert "api" in data
        assert "kafka" in data
        assert "version" in data
    
    def test_metrics_endpoint(self, client):
        """Test metrics endpoint."""
        response = client.get("/metrics")
        assert response.status_code == 200
        data = response.json()
        assert "logs_received" in data
        assert "logs_sent" in data
        assert "logs_failed" in data
        assert "logs_buffered" in data
        assert "kafka_connected" in data


class TestFirewallIngestion:
    """Tests for firewall log ingestion endpoint."""
    
    def test_ingest_valid_firewall_log(self, client):
        """Test successful firewall log ingestion."""
        payload = {
            "src_ip": "192.168.1.100",
            "dst_ip": "10.0.0.1",
            "port": 443,
            "action": "allow",
            "packet_count": 10,
            "bytes": 2048,
            "protocol": "TCP",
        }
        
        response = client.post("/ingest/firewall", json=payload)
        
        assert response.status_code == 202
        data = response.json()
        assert data["status"] in ["accepted", "buffered"]
        assert "event_id" in data
        assert len(data["event_id"]) > 0
    
    def test_ingest_firewall_log_minimal(self, client):
        """Test firewall log with minimal required fields."""
        payload = {
            "src_ip": "192.168.1.1",
            "dst_ip": "10.0.0.1",
            "port": 80,
        }
        
        response = client.post("/ingest/firewall", json=payload)
        
        assert response.status_code == 202
    
    def test_ingest_firewall_invalid_ip(self, client):
        """Test firewall log with invalid IP address."""
        payload = {
            "src_ip": "not-an-ip",
            "dst_ip": "10.0.0.1",
            "port": 80,
        }
        
        response = client.post("/ingest/firewall", json=payload)
        
        assert response.status_code == 422
    
    def test_ingest_firewall_invalid_port(self, client):
        """Test firewall log with invalid port."""
        payload = {
            "src_ip": "192.168.1.1",
            "dst_ip": "10.0.0.1",
            "port": 70000,  # Invalid
        }
        
        response = client.post("/ingest/firewall", json=payload)
        
        assert response.status_code == 422
    
    def test_ingest_firewall_empty_payload(self, client):
        """Test firewall log with empty payload."""
        response = client.post("/ingest/firewall", json={})
        
        assert response.status_code == 422


class TestWebIngestion:
    """Tests for web log ingestion endpoint."""
    
    def test_ingest_valid_web_log(self, client):
        """Test successful web log ingestion."""
        payload = {
            "src_ip": "203.0.113.50",
            "url": "/api/login",
            "method": "POST",
            "status_code": 200,
            "user_agent": "Mozilla/5.0",
            "response_time": 150,
        }
        
        response = client.post("/ingest/web", json=payload)
        
        assert response.status_code == 202
        data = response.json()
        assert data["status"] in ["accepted", "buffered"]
        assert "event_id" in data
    
    def test_ingest_web_log_minimal(self, client):
        """Test web log with minimal required fields."""
        payload = {
            "src_ip": "192.168.1.1",
            "url": "/test",
            "status_code": 200,
        }
        
        response = client.post("/ingest/web", json=payload)
        
        assert response.status_code == 202
    
    def test_ingest_web_method_uppercase(self, client):
        """Test web log method normalization."""
        payload = {
            "src_ip": "192.168.1.1",
            "url": "/test",
            "method": "get",  # lowercase
            "status_code": 200,
        }
        
        response = client.post("/ingest/web", json=payload)
        
        assert response.status_code == 202
    
    def test_ingest_web_invalid_status_code(self, client):
        """Test web log with invalid status code."""
        payload = {
            "src_ip": "192.168.1.1",
            "url": "/test",
            "status_code": 99,  # Invalid
        }
        
        response = client.post("/ingest/web", json=payload)
        
        assert response.status_code == 422


class TestSystemIngestion:
    """Tests for system log ingestion endpoint."""
    
    def test_ingest_valid_system_log(self, client):
        """Test successful system log ingestion."""
        payload = {
            "hostname": "web-server-01",
            "event_id": "4625",
            "severity": "warning",
            "message": "Failed login attempt",
            "source_ip": "192.168.1.100",
        }
        
        response = client.post("/ingest/system", json=payload)
        
        assert response.status_code == 202
        data = response.json()
        assert data["status"] in ["accepted", "buffered"]
        assert "event_id" in data
    
    def test_ingest_system_log_minimal(self, client):
        """Test system log with minimal required fields."""
        payload = {
            "hostname": "server-01",
            "event_id": "1234",
            "message": "Test event",
        }
        
        response = client.post("/ingest/system", json=payload)
        
        assert response.status_code == 202
    
    def test_ingest_system_log_no_source_ip(self, client):
        """Test system log without source IP (valid case)."""
        payload = {
            "hostname": "server-01",
            "event_id": "1234",
            "message": "Local event without IP",
        }
        
        response = client.post("/ingest/system", json=payload)
        
        assert response.status_code == 202


class TestFlowIngestion:
    """Tests for flow log ingestion endpoint."""
    
    def test_ingest_valid_flow_log(self, client):
        """Test successful flow log ingestion."""
        payload = {
            "src_ip": "192.168.1.100",
            "dst_ip": "10.0.0.1",
            "session_duration": 3600,
            "byte_delta": 102400,
            "connection_count": 50,
            "protocol": "TCP",
            "dst_port": 443,
        }
        
        response = client.post("/ingest/flow", json=payload)
        
        assert response.status_code == 202
        data = response.json()
        assert data["status"] in ["accepted", "buffered"]
        assert "event_id" in data
    
    def test_ingest_flow_log_minimal(self, client):
        """Test flow log with minimal required fields."""
        payload = {
            "src_ip": "192.168.1.1",
            "dst_ip": "10.0.0.1",
        }
        
        response = client.post("/ingest/flow", json=payload)
        
        assert response.status_code == 202
    
    def test_ingest_flow_log_with_alias(self, client):
        """Test flow log with alias field names."""
        payload = {
            "source_ip": "192.168.1.1",
            "dest_ip": "10.0.0.1",
            "duration": 1800,
            "total_bytes": 50000,
            "conn_count": 25,
        }
        
        response = client.post("/ingest/flow", json=payload)
        
        assert response.status_code == 202


class TestOpenAPIDocumentation:
    """Tests for OpenAPI documentation."""
    
    def test_openapi_schema_available(self, client):
        """Test OpenAPI schema is accessible."""
        response = client.get("/openapi.json")
        
        assert response.status_code == 200
        schema = response.json()
        assert "openapi" in schema
        assert "paths" in schema
        assert "/ingest/firewall" in schema["paths"]
        assert "/ingest/web" in schema["paths"]
        assert "/ingest/system" in schema["paths"]
        assert "/ingest/flow" in schema["paths"]
    
    def test_docs_page_available(self, client):
        """Test Swagger UI documentation is accessible."""
        response = client.get("/docs")
        
        assert response.status_code == 200
    
    def test_redoc_page_available(self, client):
        """Test ReDoc documentation is accessible."""
        response = client.get("/redoc")
        
        assert response.status_code == 200


class TestErrorHandling:
    """Tests for error handling."""
    
    def test_invalid_endpoint(self, client):
        """Test 404 for non-existent endpoint."""
        response = client.get("/invalid-endpoint")
        
        assert response.status_code == 404
    
    def test_wrong_method(self, client):
        """Test 405 for wrong HTTP method."""
        response = client.get("/ingest/firewall")  # Should be POST
        
        assert response.status_code == 405
    
    def test_invalid_json(self, client):
        """Test 422 for invalid JSON payload."""
        response = client.post(
            "/ingest/firewall",
            content="not valid json",
            headers={"Content-Type": "application/json"}
        )
        
        assert response.status_code == 422
    
    def test_missing_required_field(self, client):
        """Test 422 for missing required fields."""
        payload = {
            "src_ip": "192.168.1.1",
            # Missing dst_ip and port for firewall
        }
        
        response = client.post("/ingest/firewall", json=payload)
        
        assert response.status_code == 422


class TestContentTypes:
    """Tests for content type handling."""
    
    def test_json_content_type(self, client):
        """Test correct Content-Type for JSON payload."""
        payload = {
            "src_ip": "192.168.1.1",
            "dst_ip": "10.0.0.1",
            "port": 80,
        }
        
        response = client.post(
            "/ingest/firewall",
            json=payload,
            headers={"Content-Type": "application/json"}
        )
        
        assert response.status_code == 202
        assert response.headers["content-type"] == "application/json"


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
