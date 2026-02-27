"""
Structured JSON Logging for Production Systems
Provides consistent, machine-parseable logs for all microservices.
"""
import logging
import sys
import os
import re
import uuid
import json
from datetime import datetime
from typing import Optional, Any
from contextvars import ContextVar
from pathlib import Path

# Context variable for trace ID (for request tracking)
trace_id_var: ContextVar[str] = ContextVar('trace_id', default='')

# Configuration from environment
LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO")
LOG_FILE_PATH = os.getenv("LOG_FILE_PATH", "logs/app.log")
MASK_PII = os.getenv("MASK_PII", "true").lower() == "true"
SERVICE_NAME = os.getenv("SERVICE_NAME", "unknown-service")


def generate_trace_id() -> str:
    """Generate a unique trace ID for request tracking."""
    return str(uuid.uuid4())[:8]


def set_trace_id(trace_id: str = None) -> str:
    """Set the trace ID for the current context."""
    tid = trace_id or generate_trace_id()
    trace_id_var.set(tid)
    return tid


def get_trace_id() -> str:
    """Get the current trace ID."""
    return trace_id_var.get() or generate_trace_id()


def mask_ip_address(text: str) -> str:
    """Mask IP addresses for privacy (e.g., 192.168.1.100 -> 192.168.***.***) """
    if not MASK_PII:
        return text
    # IPv4 pattern
    ipv4_pattern = r'\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b'
    def mask_ipv4(match):
        return f"{match.group(1)}.{match.group(2)}.***.***"
    return re.sub(ipv4_pattern, mask_ipv4, str(text))


def mask_sensitive_data(data: Any) -> Any:
    """Recursively mask sensitive data in logs."""
    if not MASK_PII:
        return data
    
    if isinstance(data, str):
        # Mask IP addresses
        data = mask_ip_address(data)
        # Mask email addresses
        data = re.sub(
            r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b',
            '[EMAIL_MASKED]',
            data
        )
        return data
    elif isinstance(data, dict):
        masked = {}
        sensitive_keys = {'password', 'secret', 'api_key', 'token', 'authorization'}
        for key, value in data.items():
            if key.lower() in sensitive_keys:
                masked[key] = '[REDACTED]'
            else:
                masked[key] = mask_sensitive_data(value)
        return masked
    elif isinstance(data, list):
        return [mask_sensitive_data(item) for item in data]
    return data


class JSONFormatter(logging.Formatter):
    """Custom JSON formatter for structured logging."""
    
    def format(self, record: logging.LogRecord) -> str:
        log_entry = {
            "timestamp": datetime.utcnow().isoformat() + "Z",
            "level": record.levelname,
            "service_name": SERVICE_NAME,
            "trace_id": get_trace_id(),
            "message": mask_sensitive_data(record.getMessage()),
            "logger": record.name,
            "module": record.module,
            "function": record.funcName,
            "line": record.lineno,
        }
        
        # Add exception info if present
        if record.exc_info:
            log_entry["exception"] = self.formatException(record.exc_info)
        
        # Add extra fields if present
        if hasattr(record, 'extra_fields'):
            log_entry["extra"] = mask_sensitive_data(record.extra_fields)
        
        return json.dumps(log_entry, default=str)


class StructuredLogger:
    """Structured logger wrapper with convenience methods."""
    
    def __init__(self, name: str, service_name: str = None):
        self.logger = logging.getLogger(name)
        self.service_name = service_name or SERVICE_NAME
        self._setup_logger()
    
    def _setup_logger(self):
        """Configure the logger with JSON formatting."""
        self.logger.setLevel(getattr(logging, LOG_LEVEL.upper()))
        self.logger.handlers.clear()
        
        # Console handler (stdout for Docker)
        console_handler = logging.StreamHandler(sys.stdout)
        console_handler.setFormatter(JSONFormatter())
        self.logger.addHandler(console_handler)
        
        # File handler (optional)
        try:
            log_dir = Path(LOG_FILE_PATH).parent
            log_dir.mkdir(parents=True, exist_ok=True)
            file_handler = logging.FileHandler(LOG_FILE_PATH, encoding='utf-8')
            file_handler.setFormatter(JSONFormatter())
            self.logger.addHandler(file_handler)
        except Exception as e:
            print(f"Warning: Could not create log file: {e}")
        
        self.logger.propagate = False
    
    def _log(self, level: str, message: str, **kwargs):
        """Internal logging method with extra fields."""
        record = self.logger.makeRecord(
            self.logger.name,
            getattr(logging, level.upper()),
            "", 0, message, (), None
        )
        if kwargs:
            record.extra_fields = kwargs
        self.logger.handle(record)
    
    def info(self, message: str, **kwargs):
        """Log info level message."""
        self._log("INFO", message, **kwargs)
    
    def debug(self, message: str, **kwargs):
        """Log debug level message."""
        self._log("DEBUG", message, **kwargs)
    
    def warning(self, message: str, **kwargs):
        """Log warning level message."""
        self._log("WARNING", message, **kwargs)
    
    def error(self, message: str, **kwargs):
        """Log error level message."""
        self._log("ERROR", message, **kwargs)
    
    def critical(self, message: str, **kwargs):
        """Log critical level message."""
        self._log("CRITICAL", message, **kwargs)
    
    def security(self, message: str, event_type: str = "security_event", **kwargs):
        """Log security-related events with special handling."""
        self._log("WARNING", message, security_event=True, event_type=event_type, **kwargs)
    
    def audit(self, action: str, user: str = "system", resource: str = "", **kwargs):
        """Log audit trail for compliance."""
        self._log("INFO", f"AUDIT: {action}", 
                  audit=True, user=user, resource=resource, **kwargs)


def get_logger(name: str, service_name: str = None) -> StructuredLogger:
    """Factory function to get a configured logger."""
    return StructuredLogger(name, service_name)


# Convenience logging functions for quick imports
_default_logger = None

def _get_default_logger() -> StructuredLogger:
    global _default_logger
    if _default_logger is None:
        _default_logger = get_logger("app")
    return _default_logger

def log_info(message: str, **kwargs):
    _get_default_logger().info(message, **kwargs)

def log_debug(message: str, **kwargs):
    _get_default_logger().debug(message, **kwargs)

def log_warning(message: str, **kwargs):
    _get_default_logger().warning(message, **kwargs)

def log_error(message: str, **kwargs):
    _get_default_logger().error(message, **kwargs)

def log_security(message: str, **kwargs):
    _get_default_logger().security(message, **kwargs)


# FastAPI middleware for automatic trace ID injection
from contextlib import asynccontextmanager

class TraceIDMiddleware:
    """Middleware to automatically set trace IDs for requests."""
    
    def __init__(self, app):
        self.app = app
    
    async def __call__(self, scope, receive, send):
        if scope["type"] == "http":
            # Extract or generate trace ID
            headers = dict(scope.get("headers", []))
            trace_id = headers.get(b"x-trace-id", b"").decode() or generate_trace_id()
            set_trace_id(trace_id)
        
        await self.app(scope, receive, send)


if __name__ == "__main__":
    # Demo/test the logger
    os.environ["SERVICE_NAME"] = "test-service"
    logger = get_logger("test")
    
    set_trace_id("abc123")
    logger.info("Application started", version="1.0.0")
    logger.debug("Debug message", data={"key": "value"})
    logger.warning("Warning with IP", client_ip="192.168.1.100")
    logger.security("Unauthorized access attempt", ip="10.0.0.50", endpoint="/admin")
    logger.audit("user_login", user="admin@example.com", resource="/dashboard")
    logger.error("Something went wrong", error_code=500)
