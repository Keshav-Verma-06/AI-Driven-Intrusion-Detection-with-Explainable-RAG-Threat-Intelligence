"""
Prometheus Metrics Instrumentation for FastAPI Services
Exposes /metrics endpoint and provides decorators for custom metrics.
"""
import time
import os
from functools import wraps
from typing import Callable, Optional

from prometheus_client import (
    Counter, Histogram, Gauge, Info,
    generate_latest, CONTENT_TYPE_LATEST,
    CollectorRegistry, REGISTRY, multiprocess
)
from fastapi import FastAPI, Request, Response
from fastapi.routing import APIRoute
from starlette.middleware.base import BaseHTTPMiddleware

# Import our structured logger
try:
    from .logger import get_logger
except ImportError:
    from logger import get_logger

logger = get_logger("metrics", "prometheus-instrumentation")

# =============================================================================
# Metrics Registry and Configuration
# =============================================================================

SERVICE_NAME = os.getenv("SERVICE_NAME", "unknown-service")

# Check if running in multiprocess mode (e.g., gunicorn)
MULTIPROCESS_MODE = os.getenv("PROMETHEUS_MULTIPROC_DIR")

def get_registry():
    """Get the appropriate registry for the environment."""
    if MULTIPROCESS_MODE:
        registry = CollectorRegistry()
        multiprocess.MultiProcessCollector(registry)
        return registry
    return REGISTRY


# =============================================================================
# Standard Metrics Definitions
# =============================================================================

# HTTP Request metrics
http_requests_total = Counter(
    'http_requests_total',
    'Total number of HTTP requests',
    ['method', 'endpoint', 'status_code', 'service']
)

request_duration_seconds = Histogram(
    'request_duration_seconds',
    'HTTP request duration in seconds',
    ['method', 'endpoint', 'service'],
    buckets=[0.005, 0.01, 0.025, 0.05, 0.075, 0.1, 0.25, 0.5, 0.75, 1.0, 2.5, 5.0, 7.5, 10.0]
)

# Active requests gauge
requests_in_progress = Gauge(
    'requests_in_progress',
    'Number of requests currently being processed',
    ['service']
)

# Application-specific metrics
anomaly_detection_total = Counter(
    'anomaly_detection_total',
    'Total number of anomaly detections',
    ['result', 'severity', 'service']  # result: anomaly/benign, severity: high/medium/low
)

rag_query_total = Counter(
    'rag_query_total',
    'Total number of RAG queries',
    ['status', 'service']  # status: success/error/timeout
)

rag_latency_seconds = Histogram(
    'rag_latency_seconds',
    'RAG query latency in seconds',
    ['query_type', 'service'],
    buckets=[0.1, 0.25, 0.5, 1.0, 2.0, 5.0, 10.0, 30.0, 60.0]
)

# Kafka metrics (for ingestion module)
kafka_messages_produced = Counter(
    'kafka_messages_produced_total',
    'Total Kafka messages produced',
    ['topic', 'status', 'service']
)

kafka_messages_consumed = Counter(
    'kafka_messages_consumed_total',
    'Total Kafka messages consumed',
    ['topic', 'status', 'service']
)

kafka_consumer_lag = Gauge(
    'kafka_consumer_lag',
    'Kafka consumer lag (messages behind)',
    ['topic', 'partition', 'service']
)

# System health metrics
service_info = Info('service', 'Service information')

# Error tracking
error_count = Counter(
    'errors_total',
    'Total number of errors',
    ['error_type', 'endpoint', 'service']
)

# Security metrics
auth_attempts = Counter(
    'auth_attempts_total',
    'Authentication attempts',
    ['result', 'service']  # result: success/failure
)

rate_limit_hits = Counter(
    'rate_limit_hits_total',
    'Rate limit violations',
    ['service']
)

prompt_injection_attempts = Counter(
    'prompt_injection_attempts_total',
    'Detected prompt injection attempts',
    ['service']
)


# =============================================================================
# Metrics Middleware
# =============================================================================

class PrometheusMiddleware(BaseHTTPMiddleware):
    """Middleware to automatically instrument HTTP requests."""
    
    def __init__(self, app, service_name: str = None):
        super().__init__(app)
        self.service_name = service_name or SERVICE_NAME
    
    async def dispatch(self, request: Request, call_next):
        # Skip metrics endpoint to avoid recursion
        if request.url.path == "/metrics":
            return await call_next(request)
        
        method = request.method
        # Normalize endpoint path (remove IDs for grouping)
        path = self._normalize_path(request.url.path)
        
        # Track request start
        requests_in_progress.labels(service=self.service_name).inc()
        start_time = time.time()
        
        try:
            response = await call_next(request)
            status_code = response.status_code
            
            # Record metrics
            http_requests_total.labels(
                method=method,
                endpoint=path,
                status_code=status_code,
                service=self.service_name
            ).inc()
            
            request_duration_seconds.labels(
                method=method,
                endpoint=path,
                service=self.service_name
            ).observe(time.time() - start_time)
            
            return response
            
        except Exception as e:
            # Record error
            error_count.labels(
                error_type=type(e).__name__,
                endpoint=path,
                service=self.service_name
            ).inc()
            raise
        finally:
            requests_in_progress.labels(service=self.service_name).dec()
    
    def _normalize_path(self, path: str) -> str:
        """Normalize path by replacing IDs with placeholders."""
        import re
        # Replace UUIDs
        path = re.sub(
            r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}',
            '{id}',
            path,
            flags=re.IGNORECASE
        )
        # Replace numeric IDs
        path = re.sub(r'/\d+(?=/|$)', '/{id}', path)
        return path


# =============================================================================
# Metrics Endpoint
# =============================================================================

async def metrics_endpoint():
    """Generate Prometheus metrics output."""
    registry = get_registry()
    metrics = generate_latest(registry)
    return Response(content=metrics, media_type=CONTENT_TYPE_LATEST)


def add_metrics_endpoint(app: FastAPI, path: str = "/metrics"):
    """Add the /metrics endpoint to a FastAPI app."""
    app.get(path, include_in_schema=False)(metrics_endpoint)
    logger.info(f"Metrics endpoint added at {path}")


# =============================================================================
# Instrumentation Helpers
# =============================================================================

def record_anomaly_detection(is_anomaly: bool, severity: str = "medium"):
    """Record an anomaly detection result."""
    result = "anomaly" if is_anomaly else "benign"
    anomaly_detection_total.labels(
        result=result,
        severity=severity,
        service=SERVICE_NAME
    ).inc()

def record_rag_query(duration: float, status: str = "success", query_type: str = "explain"):
    """Record a RAG query with its latency."""
    rag_query_total.labels(
        status=status,
        service=SERVICE_NAME
    ).inc()
    rag_latency_seconds.labels(
        query_type=query_type,
        service=SERVICE_NAME
    ).observe(duration)

def record_kafka_produce(topic: str, success: bool = True):
    """Record a Kafka message production."""
    kafka_messages_produced.labels(
        topic=topic,
        status="success" if success else "error",
        service=SERVICE_NAME
    ).inc()

def record_kafka_consume(topic: str, success: bool = True):
    """Record a Kafka message consumption."""
    kafka_messages_consumed.labels(
        topic=topic,
        status="success" if success else "error",
        service=SERVICE_NAME
    ).inc()

def update_kafka_lag(topic: str, partition: int, lag: int):
    """Update Kafka consumer lag gauge."""
    kafka_consumer_lag.labels(
        topic=topic,
        partition=str(partition),
        service=SERVICE_NAME
    ).set(lag)

def record_auth_attempt(success: bool):
    """Record an authentication attempt."""
    auth_attempts.labels(
        result="success" if success else "failure",
        service=SERVICE_NAME
    ).inc()

def record_rate_limit_hit():
    """Record a rate limit violation."""
    rate_limit_hits.labels(service=SERVICE_NAME).inc()

def record_prompt_injection():
    """Record a detected prompt injection attempt."""
    prompt_injection_attempts.labels(service=SERVICE_NAME).inc()


# =============================================================================
# Decorator for Timing Functions
# =============================================================================

def timed(metric_name: str = None, labels: dict = None):
    """
    Decorator to time function execution and record to Prometheus.
    
    Usage:
        @timed("my_operation_duration_seconds")
        def my_function():
            ...
    """
    def decorator(func: Callable):
        # Create or get histogram
        name = metric_name or f"{func.__name__}_duration_seconds"
        histogram = Histogram(
            name,
            f"Duration of {func.__name__}",
            list(labels.keys()) if labels else ['service']
        )
        
        @wraps(func)
        async def async_wrapper(*args, **kwargs):
            start = time.time()
            try:
                return await func(*args, **kwargs)
            finally:
                label_values = labels or {'service': SERVICE_NAME}
                histogram.labels(**label_values).observe(time.time() - start)
        
        @wraps(func)
        def sync_wrapper(*args, **kwargs):
            start = time.time()
            try:
                return func(*args, **kwargs)
            finally:
                label_values = labels or {'service': SERVICE_NAME}
                histogram.labels(**label_values).observe(time.time() - start)
        
        import asyncio
        if asyncio.iscoroutinefunction(func):
            return async_wrapper
        return sync_wrapper
    
    return decorator


# =============================================================================
# Setup Function
# =============================================================================

def setup_metrics(app: FastAPI, service_name: str = None):
    """
    Set up Prometheus metrics for a FastAPI application.
    
    Args:
        app: FastAPI application instance
        service_name: Name of the service for labels
    """
    global SERVICE_NAME
    if service_name:
        SERVICE_NAME = service_name
    
    # Add middleware
    app.add_middleware(PrometheusMiddleware, service_name=SERVICE_NAME)
    
    # Add metrics endpoint
    add_metrics_endpoint(app)
    
    # Set service info
    service_info.info({
        'name': SERVICE_NAME,
        'version': os.getenv("SERVICE_VERSION", "1.0.0"),
    })
    
    logger.info(f"Prometheus metrics configured for {SERVICE_NAME}")


if __name__ == "__main__":
    # Demo
    print("Metrics module loaded successfully")
    print(f"Service: {SERVICE_NAME}")
    print("Available metrics:")
    print("- http_requests_total")
    print("- request_duration_seconds")
    print("- anomaly_detection_total")
    print("- rag_latency_seconds")
    print("- kafka_messages_produced_total")
    print("- kafka_consumer_lag")
