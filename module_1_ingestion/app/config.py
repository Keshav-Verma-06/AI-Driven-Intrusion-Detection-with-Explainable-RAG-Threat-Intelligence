"""
Configuration Management for Module 1 Data Ingestion Layer.

This module uses pydantic-settings to provide type-safe, environment-driven
configuration. All magic numbers (ports, topics, batch sizes) are centralized 
here for maintainability and operational flexibility.

Why This Approach:
- Zero-Day detection systems must be highly configurable to adapt to changing
  threat landscapes without code changes.
- Environment variables allow secure injection of secrets in containerized deployments.
- Validation at startup prevents runtime configuration errors.
"""

from functools import lru_cache
from typing import Optional

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """
    Application settings loaded from environment variables.
    
    All configuration is externalized to support:
    - Docker/Kubernetes deployments with ConfigMaps/Secrets
    - Local development with .env files
    - CI/CD pipelines with environment injection
    """
    
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore"
    )
    
    # API Configuration
    api_host: str = Field(
        default="0.0.0.0",
        description="Host address for the FastAPI server"
    )
    api_port: int = Field(
        default=8000,
        ge=1,
        le=65535,
        description="Port for the FastAPI server"
    )
    api_title: str = Field(
        default="IDS Log Ingestion API",
        description="OpenAPI title for documentation"
    )
    api_version: str = Field(
        default="1.0.0",
        description="API version string"
    )
    debug_mode: bool = Field(
        default=False,
        description="Enable debug mode for development"
    )
    
    # Kafka Configuration
    kafka_bootstrap_servers: str = Field(
        default="localhost:9092",
        description="Comma-separated list of Kafka broker addresses"
    )
    kafka_topic_normalized_logs: str = Field(
        default="normalized_logs",
        description="Topic for normalized security log events"
    )
    kafka_client_id: str = Field(
        default="ids-ingestion-producer",
        description="Client ID for Kafka producer identification"
    )
    kafka_acks: str = Field(
        default="all",
        description="Acknowledgment level (0, 1, or 'all' for strongest durability)"
    )
    kafka_retries: int = Field(
        default=5,
        ge=0,
        le=100,
        description="Number of retries for failed produce requests"
    )
    kafka_retry_backoff_ms: int = Field(
        default=1000,
        ge=100,
        le=30000,
        description="Backoff time in ms between retries"
    )
    kafka_max_batch_size: int = Field(
        default=16384,
        description="Maximum batch size in bytes for producer"
    )
    kafka_linger_ms: int = Field(
        default=10,
        description="Time to wait for additional messages before sending batch"
    )
    kafka_compression_type: str = Field(
        default="gzip",
        description="Compression algorithm (none, gzip, snappy, lz4, zstd)"
    )
    kafka_connection_timeout_ms: int = Field(
        default=10000,
        description="Timeout for initial connection to Kafka"
    )
    kafka_request_timeout_ms: int = Field(
        default=30000,
        description="Timeout for produce requests"
    )
    
    # Circuit Breaker Configuration
    circuit_breaker_threshold: int = Field(
        default=5,
        ge=1,
        le=100,
        description="Number of failures before circuit opens"
    )
    circuit_breaker_timeout_sec: int = Field(
        default=30,
        ge=5,
        le=300,
        description="Time in seconds before attempting to close circuit"
    )
    
    # Memory Buffer Configuration (for graceful degradation)
    memory_buffer_enabled: bool = Field(
        default=True,
        description="Enable in-memory buffering when Kafka is unavailable"
    )
    memory_buffer_max_size: int = Field(
        default=10000,
        ge=100,
        le=1000000,
        description="Maximum number of logs to buffer in memory"
    )
    
    # CORS Configuration
    cors_origins: str = Field(
        default="*",
        description="Comma-separated list of allowed CORS origins"
    )
    
    # Logging Configuration
    log_level: str = Field(
        default="INFO",
        description="Logging level (DEBUG, INFO, WARNING, ERROR, CRITICAL)"
    )
    
    @field_validator("kafka_acks")
    @classmethod
    def validate_acks(cls, v: str) -> str:
        """Validate Kafka acknowledgment level."""
        valid_acks = {"0", "1", "all"}
        if v not in valid_acks:
            raise ValueError(f"kafka_acks must be one of {valid_acks}")
        return v
    
    @field_validator("kafka_compression_type")
    @classmethod
    def validate_compression(cls, v: str) -> str:
        """Validate Kafka compression type."""
        valid_types = {"none", "gzip", "snappy", "lz4", "zstd"}
        if v not in valid_types:
            raise ValueError(f"kafka_compression_type must be one of {valid_types}")
        return v
    
    @field_validator("log_level")
    @classmethod
    def validate_log_level(cls, v: str) -> str:
        """Validate logging level."""
        valid_levels = {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}
        v_upper = v.upper()
        if v_upper not in valid_levels:
            raise ValueError(f"log_level must be one of {valid_levels}")
        return v_upper
    
    @property
    def cors_origins_list(self) -> list[str]:
        """Parse CORS origins into a list."""
        return [origin.strip() for origin in self.cors_origins.split(",")]
    
    @property
    def kafka_bootstrap_servers_list(self) -> list[str]:
        """Parse Kafka bootstrap servers into a list."""
        return [server.strip() for server in self.kafka_bootstrap_servers.split(",")]


@lru_cache()
def get_settings() -> Settings:
    """
    Get cached application settings.
    
    Using lru_cache ensures settings are loaded once and reused,
    avoiding repeated file I/O and environment parsing.
    
    Returns:
        Settings: Validated application configuration
    """
    return Settings()
