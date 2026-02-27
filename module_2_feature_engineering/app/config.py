"""
Configuration Management for Module 2 Feature Engineering.

Centralized configuration using environment variables with sensible defaults.
"""

import os
from dataclasses import dataclass, field
from typing import List


@dataclass
class KafkaConfig:
    """Kafka consumer configuration."""
    bootstrap_servers: str = field(
        default_factory=lambda: os.getenv("KAFKA_BOOTSTRAP_SERVERS", "localhost:9093")
    )
    input_topic: str = field(
        default_factory=lambda: os.getenv("KAFKA_INPUT_TOPIC", "normalized_logs")
    )
    output_topic: str = field(
        default_factory=lambda: os.getenv("KAFKA_OUTPUT_TOPIC", "ready_for_model")
    )
    consumer_group: str = field(
        default_factory=lambda: os.getenv("KAFKA_CONSUMER_GROUP", "feature-engineering-group")
    )


@dataclass
class WindowConfig:
    """Sliding window configuration for session aggregation."""
    # Size of the sliding window in seconds
    window_size_sec: int = field(
        default_factory=lambda: int(os.getenv("WINDOW_SIZE_SEC", "60"))
    )
    # How often to compute features (in seconds)
    aggregation_interval_sec: int = field(
        default_factory=lambda: int(os.getenv("AGGREGATION_INTERVAL_SEC", "10"))
    )
    # Minimum events required before computing features (cold start handling)
    min_events_threshold: int = field(
        default_factory=lambda: int(os.getenv("MIN_EVENTS_THRESHOLD", "5"))
    )
    # Cleanup IPs that haven't been seen for this many seconds
    cleanup_timeout_sec: int = field(
        default_factory=lambda: int(os.getenv("CLEANUP_TIMEOUT_SEC", "120"))
    )
    # Maximum events to keep per IP (memory safety)
    max_events_per_ip: int = field(
        default_factory=lambda: int(os.getenv("MAX_EVENTS_PER_IP", "10000"))
    )


@dataclass
class OutputConfig:
    """Output and storage configuration."""
    data_dir: str = field(
        default_factory=lambda: os.getenv("DATA_DIR", "./data")
    )
    parquet_file: str = field(
        default_factory=lambda: os.getenv("PARQUET_FILE", "features_raw.parquet")
    )
    save_interval_sec: int = field(
        default_factory=lambda: int(os.getenv("SAVE_INTERVAL_SEC", "30"))
    )
    inference_mode: bool = field(
        default_factory=lambda: os.getenv("INFERENCE_MODE", "false").lower() == "true"
    )


@dataclass
class Settings:
    """Main settings container."""
    kafka: KafkaConfig = field(default_factory=KafkaConfig)
    window: WindowConfig = field(default_factory=WindowConfig)
    output: OutputConfig = field(default_factory=OutputConfig)
    log_level: str = field(
        default_factory=lambda: os.getenv("LOG_LEVEL", "INFO")
    )


def get_settings() -> Settings:
    """Get application settings."""
    return Settings()
