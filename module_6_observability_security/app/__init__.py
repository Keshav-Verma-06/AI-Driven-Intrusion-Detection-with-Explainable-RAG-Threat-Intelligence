"""
Module 6: Production Hardening, Observability & Security
Enterprise-grade components for monitoring, security, and resilience.
"""
from .logger import (
    get_logger,
    set_trace_id,
    get_trace_id,
    generate_trace_id,
    log_info,
    log_debug,
    log_warning,
    log_error,
    log_security,
    TraceIDMiddleware,
)

from .security import (
    setup_security,
    verify_api_key,
    detect_prompt_injection,
    validate_prompt_input,
    sanitize_input,
    APIKeyMiddleware,
    InputSanitizationMiddleware,
    RateLimitMiddleware,
    rate_limiter,
)

from .metrics import (
    setup_metrics,
    PrometheusMiddleware,
    record_anomaly_detection,
    record_rag_query,
    record_kafka_produce,
    record_kafka_consume,
    update_kafka_lag,
    record_auth_attempt,
    record_rate_limit_hit,
    record_prompt_injection,
    timed,
)

from .integration import (
    harden_fastapi_app,
    get_production_logger,
    create_hardened_app,
)

__all__ = [
    # Logger
    "get_logger",
    "set_trace_id",
    "get_trace_id",
    "generate_trace_id",
    "log_info",
    "log_debug",
    "log_warning",
    "log_error",
    "log_security",
    "TraceIDMiddleware",
    # Security
    "setup_security",
    "verify_api_key",
    "detect_prompt_injection",
    "validate_prompt_input",
    "sanitize_input",
    "APIKeyMiddleware",
    "InputSanitizationMiddleware",
    "RateLimitMiddleware",
    "rate_limiter",
    # Metrics
    "setup_metrics",
    "PrometheusMiddleware",
    "record_anomaly_detection",
    "record_rag_query",
    "record_kafka_produce",
    "record_kafka_consume",
    "update_kafka_lag",
    "record_auth_attempt",
    "record_rate_limit_hit",
    "record_prompt_injection",
    "timed",
]

__version__ = "1.0.0"
