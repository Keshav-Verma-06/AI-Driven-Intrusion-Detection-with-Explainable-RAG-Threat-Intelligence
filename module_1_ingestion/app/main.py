"""
FastAPI Application Entry Point for Module 1 Data Ingestion Layer.

This module provides the REST API gateway for security log ingestion:
- POST endpoints for different log types
- Health check for monitoring
- Metrics for Prometheus scraping
- CORS support for cross-origin requests

Why This Approach:
- FastAPI provides automatic OpenAPI documentation
- Async endpoints enable high throughput
- Pydantic validation catches malformed data early
- Lifespan events ensure proper resource management

Architecture:
    Client -> FastAPI -> Pydantic Validation -> Normalization -> Kafka
"""

import logging
import sys
from contextlib import asynccontextmanager
from typing import Any, Dict, Union

from fastapi import FastAPI, HTTPException, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from .config import Settings, get_settings
from .kafka_producer import KafkaProducerService, get_kafka_producer
from .schemas import (
    ErrorResponse,
    FirewallLog,
    FlowLog,
    HealthResponse,
    IngestionResponse,
    MetricsResponse,
    SystemLog,
    UnifiedLog,
    WebLog,
)

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
    handlers=[logging.StreamHandler(sys.stdout)]
)
logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    """
    Application lifespan manager for startup/shutdown events.
    
    Startup:
    - Initialize logging based on config
    - Connect to Kafka with retry logic
    
    Shutdown:
    - Flush pending messages
    - Close Kafka connection gracefully
    """
    settings = get_settings()
    
    # Update log level from config
    log_level = getattr(logging, settings.log_level, logging.INFO)
    logging.getLogger().setLevel(log_level)
    
    logger.info("=" * 60)
    logger.info("Starting IDS Log Ingestion Service")
    logger.info(f"API Version: {settings.api_version}")
    logger.info(f"Kafka Servers: {settings.kafka_bootstrap_servers}")
    logger.info(f"Target Topic: {settings.kafka_topic_normalized_logs}")
    logger.info("=" * 60)
    
    # Start Kafka producer
    kafka_producer = get_kafka_producer()
    await kafka_producer.start()
    
    yield
    
    # Shutdown
    logger.info("Shutting down IDS Log Ingestion Service...")
    await kafka_producer.stop()
    logger.info("Service stopped gracefully")


# Initialize FastAPI app
settings = get_settings()

app = FastAPI(
    title=settings.api_title,
    version=settings.api_version,
    description="""
## AI-Driven Intrusion Detection System - Log Ingestion API

This API provides endpoints for ingesting heterogeneous security logs and 
streaming them to Kafka for downstream anomaly detection and threat intelligence.

### Features
- **Multi-source ingestion**: Firewall, Web, System, and Network Flow logs
- **Schema validation**: Pydantic v2 models ensure data quality
- **Normalization**: Unified schema for ML processing
- **Fault tolerance**: Circuit breaker and memory buffering
- **Observability**: Health checks and Prometheus metrics

### Architecture
```
Client -> POST /ingest/* -> Validation -> Normalization -> Kafka
```

### Log Types
| Type | Description | Key Fields |
|------|-------------|------------|
| Firewall | Network perimeter events | src_ip, dst_ip, port, action |
| Web | HTTP request logs | url, method, status_code |
| System | OS events | hostname, event_id, severity |
| Flow | Network sessions | duration, bytes, connections |
""",
    openapi_tags=[
        {"name": "ingestion", "description": "Log ingestion endpoints"},
        {"name": "health", "description": "Health and metrics endpoints"},
    ],
    lifespan=lifespan,
    docs_url="/docs",
    redoc_url="/redoc",
)

# CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins_list,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# Exception handlers
@app.exception_handler(HTTPException)
async def http_exception_handler(request, exc: HTTPException):
    """Handle HTTP exceptions with structured response."""
    return JSONResponse(
        status_code=exc.status_code,
        content=ErrorResponse(
            error=f"HTTP {exc.status_code}",
            detail=exc.detail,
        ).model_dump()
    )


@app.exception_handler(ValueError)
async def validation_exception_handler(request, exc: ValueError):
    """Handle validation errors."""
    logger.warning(f"Validation error: {exc}")
    return JSONResponse(
        status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
        content=ErrorResponse(
            error="Validation Error",
            detail=str(exc),
        ).model_dump()
    )


# Helper function for processing logs
async def process_and_send_log(
    log_model: Union[FirewallLog, WebLog, SystemLog, FlowLog],
    log_type_name: str
) -> IngestionResponse:
    """
    Process incoming log: normalize and send to Kafka.
    
    Args:
        log_model: Validated log model instance
        log_type_name: Human-readable log type for logging
        
    Returns:
        IngestionResponse: Success response with event_id
        
    Raises:
        HTTPException: If processing fails critically
    """
    try:
        # Normalize to unified schema
        unified_log: UnifiedLog = log_model.normalize()
        
        logger.debug(
            f"Normalized {log_type_name} log: {unified_log.event_id} "
            f"from {unified_log.source_ip}"
        )
        
        # Send to Kafka
        kafka_producer = get_kafka_producer()
        sent = await kafka_producer.send_log(unified_log)
        
        if sent:
            return IngestionResponse(
                status="accepted",
                event_id=unified_log.event_id,
                message=f"{log_type_name} log sent to Kafka"
            )
        else:
            # Buffered or failed - still return 202 as we queued it
            return IngestionResponse(
                status="buffered",
                event_id=unified_log.event_id,
                message=f"{log_type_name} log buffered for retry"
            )
            
    except ValueError as e:
        logger.error(f"Validation error in {log_type_name} log: {e}")
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(e)
        )
    except Exception as e:
        logger.error(f"Error processing {log_type_name} log: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Internal error processing log: {str(e)}"
        )


# Ingestion endpoints
@app.post(
    "/ingest/firewall",
    response_model=IngestionResponse,
    status_code=status.HTTP_202_ACCEPTED,
    tags=["ingestion"],
    summary="Ingest Firewall Log",
    description="""
Ingest a firewall/network perimeter log event.

Accepts logs from various firewall formats (Cisco ASA, pfSense, iptables, etc.)
and normalizes them to a unified schema for anomaly detection.

**Use Cases:**
- Port scan detection
- Blocked attack attempts
- Traffic policy violations

**Example Sources:**
- Cisco ASA syslogs
- pfSense filter logs
- AWS VPC Flow Logs (firewall perspective)
""",
    responses={
        202: {"description": "Log accepted for processing"},
        422: {"description": "Validation error", "model": ErrorResponse},
        500: {"description": "Internal error", "model": ErrorResponse},
    }
)
async def ingest_firewall_log(log: FirewallLog) -> IngestionResponse:
    """
    Ingest a firewall log entry.
    
    The log is validated, normalized to unified schema, and sent to Kafka.
    Returns 202 Accepted with event_id for tracking.
    """
    return await process_and_send_log(log, "Firewall")


@app.post(
    "/ingest/web",
    response_model=IngestionResponse,
    status_code=status.HTTP_202_ACCEPTED,
    tags=["ingestion"],
    summary="Ingest Web Server Log",
    description="""
Ingest a web server access log event.

Accepts logs in Combined Log Format or similar structures and normalizes
them for web attack detection.

**Use Cases:**
- SQL injection attempts
- XSS attack detection
- Credential stuffing
- Web scraping detection

**Example Sources:**
- Apache access logs
- Nginx access logs
- IIS logs
- Application reverse proxy logs
""",
    responses={
        202: {"description": "Log accepted for processing"},
        422: {"description": "Validation error", "model": ErrorResponse},
        500: {"description": "Internal error", "model": ErrorResponse},
    }
)
async def ingest_web_log(log: WebLog) -> IngestionResponse:
    """
    Ingest a web server log entry.
    
    The log is validated, normalized to unified schema, and sent to Kafka.
    Returns 202 Accepted with event_id for tracking.
    """
    return await process_and_send_log(log, "Web")


@app.post(
    "/ingest/system",
    response_model=IngestionResponse,
    status_code=status.HTTP_202_ACCEPTED,
    tags=["ingestion"],
    summary="Ingest System/OS Log",
    description="""
Ingest a system or operating system event log.

Accepts logs from Windows Event Log, Linux syslog, or similar system
event sources for host-based intrusion detection.

**Use Cases:**
- Privilege escalation detection
- Malware execution indicators
- Authentication anomalies
- Configuration changes

**Example Sources:**
- Windows Security Event Log
- Linux auth.log
- Linux auditd
- macOS Unified Log
""",
    responses={
        202: {"description": "Log accepted for processing"},
        422: {"description": "Validation error", "model": ErrorResponse},
        500: {"description": "Internal error", "model": ErrorResponse},
    }
)
async def ingest_system_log(log: SystemLog) -> IngestionResponse:
    """
    Ingest a system/OS log entry.
    
    The log is validated, normalized to unified schema, and sent to Kafka.
    Returns 202 Accepted with event_id for tracking.
    """
    return await process_and_send_log(log, "System")


@app.post(
    "/ingest/flow",
    response_model=IngestionResponse,
    status_code=status.HTTP_202_ACCEPTED,
    tags=["ingestion"],
    summary="Ingest Network Flow Log",
    description="""
Ingest a network flow/session aggregation log.

Accepts NetFlow, IPFIX, sFlow, or similar flow records for
network behavior analysis.

**Use Cases:**
- C2 beaconing detection
- Data exfiltration monitoring
- Lateral movement detection
- DDoS identification

**Example Sources:**
- Cisco NetFlow
- IPFIX exports
- Zeek conn.log
- AWS VPC Flow Logs
""",
    responses={
        202: {"description": "Log accepted for processing"},
        422: {"description": "Validation error", "model": ErrorResponse},
        500: {"description": "Internal error", "model": ErrorResponse},
    }
)
async def ingest_flow_log(log: FlowLog) -> IngestionResponse:
    """
    Ingest a network flow log entry.
    
    The log is validated, normalized to unified schema, and sent to Kafka.
    Returns 202 Accepted with event_id for tracking.
    """
    return await process_and_send_log(log, "Flow")


# Health and metrics endpoints
@app.get(
    "/health",
    response_model=HealthResponse,
    tags=["health"],
    summary="Health Check",
    description="""
Check the health status of the API and its dependencies.

Returns the status of:
- API service
- Kafka connectivity
- Current version

Use for:
- Kubernetes liveness/readiness probes
- Load balancer health checks
- Monitoring dashboards
""",
)
async def health_check() -> HealthResponse:
    """
    Check API and Kafka health status.
    
    Returns overall service health for monitoring.
    """
    kafka_producer = get_kafka_producer()
    kafka_status = "connected" if kafka_producer.is_connected else "disconnected"
    
    overall_status = "healthy" if kafka_producer.is_connected else "degraded"
    
    return HealthResponse(
        status=overall_status,
        api="up",
        kafka=kafka_status,
        version=settings.api_version
    )


@app.get(
    "/metrics",
    response_model=MetricsResponse,
    tags=["health"],
    summary="Service Metrics",
    description="""
Get operational metrics for monitoring.

Returns counts of:
- Logs received
- Logs successfully sent
- Logs failed/dropped
- Logs in memory buffer

Use for:
- Prometheus scraping
- Grafana dashboards
- Alerting thresholds
""",
)
async def get_metrics() -> MetricsResponse:
    """
    Get service metrics for monitoring.
    
    Returns counters for Prometheus-style observability.
    """
    kafka_producer = get_kafka_producer()
    metrics = kafka_producer.metrics
    
    return MetricsResponse(
        logs_received=metrics.logs_received,
        logs_sent=metrics.logs_sent,
        logs_failed=metrics.logs_failed,
        logs_buffered=metrics.logs_buffered,
        kafka_connected=kafka_producer.is_connected
    )


@app.get(
    "/",
    tags=["health"],
    summary="API Info",
    include_in_schema=False,
)
async def root() -> Dict[str, Any]:
    """Root endpoint with API information."""
    return {
        "name": settings.api_title,
        "version": settings.api_version,
        "docs_url": "/docs",
        "health_url": "/health",
        "metrics_url": "/metrics",
    }


# Entry point for running with uvicorn directly
if __name__ == "__main__":
    import uvicorn
    
    uvicorn.run(
        "app.main:app",
        host=settings.api_host,
        port=settings.api_port,
        reload=settings.debug_mode,
        log_level=settings.log_level.lower(),
    )
