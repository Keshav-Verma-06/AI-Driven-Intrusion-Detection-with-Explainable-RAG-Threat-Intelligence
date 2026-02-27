"""
Integration Helpers for Module 6
================================
Easy-to-use functions to add observability and security to existing services.

Usage:
    from module_6_observability_security.app.integration import harden_fastapi_app
    
    app = FastAPI()
    harden_fastapi_app(app, "my-service")
"""
import os
import sys
from typing import Optional

from fastapi import FastAPI

try:
    from .logger import get_logger, set_trace_id, generate_trace_id
    from .security import (
        APIKeyMiddleware, 
        InputSanitizationMiddleware, 
        RateLimitMiddleware,
        load_api_keys
    )
    from .metrics import setup_metrics, PrometheusMiddleware
except ImportError:
    from logger import get_logger, set_trace_id, generate_trace_id
    from security import (
        APIKeyMiddleware, 
        InputSanitizationMiddleware, 
        RateLimitMiddleware,
        load_api_keys
    )
    from metrics import setup_metrics, PrometheusMiddleware


def harden_fastapi_app(
    app: FastAPI,
    service_name: str,
    enable_security: bool = True,
    enable_metrics: bool = True,
    enable_logging: bool = True,
    enable_rate_limiting: bool = True,
    enable_input_sanitization: bool = True,
    enable_api_key_auth: bool = True,
) -> FastAPI:
    """
    Apply production hardening to a FastAPI application.
    
    This function adds all Module 6 features:
    - Structured logging
    - API key authentication
    - Rate limiting
    - Prompt injection protection
    - Prometheus metrics
    
    Args:
        app: FastAPI application instance
        service_name: Name of the service for logging and metrics
        enable_security: Enable all security features
        enable_metrics: Enable Prometheus metrics
        enable_logging: Enable structured logging setup
        enable_rate_limiting: Enable rate limiting middleware
        enable_input_sanitization: Enable prompt injection protection
        enable_api_key_auth: Enable API key authentication
    
    Returns:
        The hardened FastAPI application
    
    Example:
        ```python
        from fastapi import FastAPI
        from module_6_observability_security.app.integration import harden_fastapi_app
        
        app = FastAPI()
        app = harden_fastapi_app(app, "my-service")
        
        @app.get("/")
        def root():
            return {"status": "ok"}
        ```
    """
    # Set environment variable for service name
    os.environ["SERVICE_NAME"] = service_name
    
    # Get logger for this service
    logger = get_logger(service_name, service_name)
    logger.info(f"Hardening FastAPI app: {service_name}")
    
    # Reload API keys (in case env vars were set after initial import)
    load_api_keys()
    
    # Apply middlewares in correct order (innermost first)
    # Order of execution: Rate Limit → API Key → Input Sanitization → Your Handler
    
    if enable_security and enable_input_sanitization:
        app.add_middleware(InputSanitizationMiddleware)
        logger.info("Input sanitization middleware enabled")
    
    if enable_security and enable_api_key_auth:
        app.add_middleware(APIKeyMiddleware)
        logger.info("API key authentication middleware enabled")
    
    if enable_security and enable_rate_limiting:
        app.add_middleware(RateLimitMiddleware)
        logger.info("Rate limiting middleware enabled")
    
    # Add Prometheus metrics
    if enable_metrics:
        setup_metrics(app, service_name)
        logger.info("Prometheus metrics enabled")
    
    logger.info(f"App hardening complete for {service_name}")
    
    return app


def get_production_logger(service_name: str):
    """
    Get a pre-configured structured logger.
    
    Args:
        service_name: Name of the service
    
    Returns:
        StructuredLogger instance
    
    Example:
        ```python
        from module_6_observability_security.app.integration import get_production_logger
        
        logger = get_production_logger("my-service")
        logger.info("Processing request", user_id="123")
        ```
    """
    os.environ.setdefault("SERVICE_NAME", service_name)
    return get_logger(service_name, service_name)


def create_hardened_app(
    title: str,
    service_name: str,
    description: str = "",
    version: str = "1.0.0",
    **kwargs
) -> FastAPI:
    """
    Create a new FastAPI app with production hardening already applied.
    
    Args:
        title: API title
        service_name: Service name for logging and metrics
        description: API description
        version: API version
        **kwargs: Additional arguments passed to harden_fastapi_app
    
    Returns:
        Hardened FastAPI application
    
    Example:
        ```python
        from module_6_observability_security.app.integration import create_hardened_app
        
        app = create_hardened_app(
            title="My Secure API",
            service_name="my-api",
            description="Production-ready API"
        )
        
        @app.get("/")
        def root():
            return {"status": "ok"}
        ```
    """
    app = FastAPI(
        title=title,
        description=description,
        version=version,
    )
    
    return harden_fastapi_app(app, service_name, **kwargs)


# Convenience re-exports
__all__ = [
    "harden_fastapi_app",
    "get_production_logger",
    "create_hardened_app",
    "get_logger",
    "set_trace_id",
    "generate_trace_id",
]
