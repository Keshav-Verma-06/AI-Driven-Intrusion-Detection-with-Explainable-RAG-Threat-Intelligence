"""
Async Kafka Producer Service for Module 1 Data Ingestion Layer.

This module implements a production-grade Kafka producer with:
- Singleton pattern for resource efficiency
- Exponential backoff retry logic
- Circuit breaker for fault tolerance
- In-memory buffering for graceful degradation
- Proper lifecycle management

Why This Approach:
- Zero-Day detection requires high-throughput, fault-tolerant streaming
- Async I/O prevents blocking during network latency spikes
- Circuit breaker prevents cascade failures when Kafka is unavailable
- Memory buffer ensures no log loss during brief outages
"""

import asyncio
import json
import logging
import time
from collections import deque
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Deque, Dict, Optional

from aiokafka import AIOKafkaProducer
from aiokafka.errors import KafkaConnectionError, KafkaError

from .config import Settings, get_settings
from .schemas import UnifiedLog

logger = logging.getLogger(__name__)


class CircuitState(Enum):
    """Circuit breaker states."""
    CLOSED = "closed"      # Normal operation
    OPEN = "open"          # Failing, reject requests
    HALF_OPEN = "half_open"  # Testing recovery


@dataclass
class CircuitBreaker:
    """
    Circuit breaker implementation for Kafka fault tolerance.
    
    Prevents cascade failures by:
    - Counting consecutive failures
    - Opening circuit after threshold exceeded
    - Allowing test requests after timeout
    - Auto-closing after successful test
    
    Attributes:
        failure_threshold: Failures before opening
        recovery_timeout: Seconds before half-open test
        failure_count: Current consecutive failures
        last_failure_time: Timestamp of last failure
        state: Current circuit state
    """
    failure_threshold: int = 5
    recovery_timeout: int = 30
    failure_count: int = field(default=0, init=False)
    last_failure_time: float = field(default=0.0, init=False)
    state: CircuitState = field(default=CircuitState.CLOSED, init=False)
    
    def record_failure(self) -> None:
        """Record a failure and potentially open the circuit."""
        self.failure_count += 1
        self.last_failure_time = time.time()
        
        if self.failure_count >= self.failure_threshold:
            self.state = CircuitState.OPEN
            logger.warning(
                f"Circuit breaker OPEN after {self.failure_count} failures. "
                f"Will retry in {self.recovery_timeout}s"
            )
    
    def record_success(self) -> None:
        """Record a success and close the circuit."""
        self.failure_count = 0
        self.state = CircuitState.CLOSED
        logger.info("Circuit breaker CLOSED - Kafka connection recovered")
    
    def can_execute(self) -> bool:
        """
        Check if request should be allowed through.
        
        Returns:
            bool: True if circuit allows request
        """
        if self.state == CircuitState.CLOSED:
            return True
        
        if self.state == CircuitState.OPEN:
            # Check if recovery timeout has elapsed
            if time.time() - self.last_failure_time >= self.recovery_timeout:
                self.state = CircuitState.HALF_OPEN
                logger.info("Circuit breaker HALF-OPEN - testing connection")
                return True
            return False
        
        # HALF_OPEN - allow one test request
        return True


@dataclass
class ProducerMetrics:
    """
    Metrics tracking for observability.
    
    Tracks:
    - Total logs received
    - Successful sends
    - Failed sends
    - Currently buffered logs
    """
    logs_received: int = 0
    logs_sent: int = 0
    logs_failed: int = 0
    logs_buffered: int = 0
    
    def to_dict(self) -> Dict[str, Any]:
        """Export metrics as dictionary."""
        return {
            "logs_received": self.logs_received,
            "logs_sent": self.logs_sent,
            "logs_failed": self.logs_failed,
            "logs_buffered": self.logs_buffered,
        }


class KafkaProducerService:
    """
    Singleton Kafka producer service with fault tolerance.
    
    Features:
    - Async non-blocking production
    - Automatic retry with exponential backoff
    - Circuit breaker to prevent cascade failures
    - In-memory buffer for graceful degradation
    - Proper startup/shutdown lifecycle
    
    Usage:
        service = KafkaProducerService()
        await service.start()
        await service.send_log(unified_log)
        await service.stop()
    """
    
    _instance: Optional["KafkaProducerService"] = None
    _initialized: bool = False
    
    def __new__(cls) -> "KafkaProducerService":
        """Singleton pattern - ensure only one instance exists."""
        if cls._instance is None:
            cls._instance = super().__new__(cls)
        return cls._instance
    
    def __init__(self) -> None:
        """Initialize producer service (only once due to singleton)."""
        if self._initialized:
            return
        
        self._settings: Settings = get_settings()
        self._producer: Optional[AIOKafkaProducer] = None
        self._is_connected: bool = False
        self._is_starting: bool = False
        
        # Circuit breaker for fault tolerance
        self._circuit_breaker = CircuitBreaker(
            failure_threshold=self._settings.circuit_breaker_threshold,
            recovery_timeout=self._settings.circuit_breaker_timeout_sec
        )
        
        # In-memory buffer for graceful degradation
        self._buffer: Deque[UnifiedLog] = deque(
            maxlen=self._settings.memory_buffer_max_size
        )
        self._buffer_enabled: bool = self._settings.memory_buffer_enabled
        
        # Metrics tracking
        self._metrics = ProducerMetrics()
        
        # Background task for buffer flushing
        self._flush_task: Optional[asyncio.Task] = None
        
        self._initialized = True
        logger.info("KafkaProducerService initialized")
    
    @property
    def is_connected(self) -> bool:
        """Check if producer is connected to Kafka."""
        return self._is_connected and self._producer is not None
    
    @property
    def metrics(self) -> ProducerMetrics:
        """Get current metrics."""
        self._metrics.logs_buffered = len(self._buffer)
        return self._metrics
    
    async def start(self) -> None:
        """
        Start the Kafka producer with retry logic.
        
        Uses exponential backoff for connection retries:
        - Initial delay: 1 second
        - Max delay: 30 seconds
        - Factor: 2x per retry
        """
        if self._is_connected:
            logger.info("Producer already connected")
            return
        
        if self._is_starting:
            logger.info("Producer connection already in progress")
            return
        
        self._is_starting = True
        retry_count = 0
        max_retries = self._settings.kafka_retries
        base_delay = self._settings.kafka_retry_backoff_ms / 1000
        
        while retry_count <= max_retries:
            try:
                logger.info(
                    f"Connecting to Kafka at {self._settings.kafka_bootstrap_servers} "
                    f"(attempt {retry_count + 1}/{max_retries + 1})"
                )
                
                self._producer = AIOKafkaProducer(
                    bootstrap_servers=self._settings.kafka_bootstrap_servers,
                    client_id=self._settings.kafka_client_id,
                    acks=self._settings.kafka_acks,
                    max_batch_size=self._settings.kafka_max_batch_size,
                    linger_ms=self._settings.kafka_linger_ms,
                    compression_type=self._settings.kafka_compression_type,
                    request_timeout_ms=self._settings.kafka_request_timeout_ms,
                )
                
                await asyncio.wait_for(
                    self._producer.start(),
                    timeout=self._settings.kafka_connection_timeout_ms / 1000
                )
                
                self._is_connected = True
                self._is_starting = False
                self._circuit_breaker.record_success()
                
                logger.info("Successfully connected to Kafka")
                
                # Start background buffer flushing
                self._flush_task = asyncio.create_task(self._flush_buffer_loop())
                
                return
                
            except asyncio.TimeoutError:
                logger.error(f"Connection timeout on attempt {retry_count + 1}")
            except KafkaConnectionError as e:
                logger.error(f"Kafka connection error: {e}")
            except Exception as e:
                logger.error(f"Unexpected error connecting to Kafka: {e}")
            
            retry_count += 1
            if retry_count <= max_retries:
                # Exponential backoff with jitter
                delay = min(base_delay * (2 ** retry_count), 30)
                logger.info(f"Retrying in {delay:.1f} seconds...")
                await asyncio.sleep(delay)
        
        self._is_starting = False
        self._circuit_breaker.record_failure()
        logger.critical(
            "Failed to connect to Kafka after all retries. "
            f"Buffering enabled: {self._buffer_enabled}"
        )
    
    async def stop(self) -> None:
        """
        Gracefully stop the producer.
        
        - Cancels background tasks
        - Flushes pending messages
        - Closes Kafka connection
        """
        logger.info("Stopping Kafka producer...")
        
        # Cancel flush task
        if self._flush_task:
            self._flush_task.cancel()
            try:
                await self._flush_task
            except asyncio.CancelledError:
                pass
        
        # Flush remaining buffer
        if self._buffer:
            logger.info(f"Flushing {len(self._buffer)} buffered logs...")
            await self._flush_buffer()
        
        # Close producer
        if self._producer:
            try:
                await self._producer.stop()
            except Exception as e:
                logger.error(f"Error stopping producer: {e}")
        
        self._producer = None
        self._is_connected = False
        logger.info("Kafka producer stopped")
    
    async def send_log(self, log: UnifiedLog) -> bool:
        """
        Send a normalized log to Kafka.
        
        Flow:
        1. Check circuit breaker
        2. Serialize log to JSON
        3. Send to Kafka topic
        4. On failure: buffer if enabled, record failure
        
        Args:
            log: Normalized log to send
            
        Returns:
            bool: True if sent successfully, False if buffered/failed
        """
        self._metrics.logs_received += 1
        
        # Check circuit breaker
        if not self._circuit_breaker.can_execute():
            logger.warning("Circuit open - buffering log")
            return self._buffer_log(log)
        
        # Ensure producer is connected
        if not self._is_connected:
            logger.warning("Producer not connected - attempting reconnect")
            await self.start()
            if not self._is_connected:
                return self._buffer_log(log)
        
        try:
            # Serialize log
            value = log.to_kafka_message()
            
            # Create headers for routing and filtering
            headers = [
                ("log_type", log.log_type.value.encode("utf-8")),
                ("source_ip", log.source_ip.encode("utf-8")),
                ("event_id", log.event_id.encode("utf-8")),
            ]
            
            # Send to Kafka
            await self._producer.send_and_wait(
                self._settings.kafka_topic_normalized_logs,
                value=value,
                headers=headers,
                key=log.source_ip.encode("utf-8"),  # Partition by source IP
            )
            
            self._metrics.logs_sent += 1
            self._circuit_breaker.record_success()
            
            logger.debug(f"Sent log {log.event_id} to Kafka")
            return True
            
        except KafkaError as e:
            logger.error(f"Kafka error sending log: {e}")
            self._circuit_breaker.record_failure()
            return self._buffer_log(log)
        except Exception as e:
            logger.error(f"Unexpected error sending log: {e}")
            self._circuit_breaker.record_failure()
            return self._buffer_log(log)
    
    def _buffer_log(self, log: UnifiedLog) -> bool:
        """
        Buffer log in memory for later retry.
        
        Args:
            log: Log to buffer
            
        Returns:
            bool: False (indicates log was not sent immediately)
        """
        if not self._buffer_enabled:
            self._metrics.logs_failed += 1
            logger.error(f"Buffering disabled - log {log.event_id} lost")
            return False
        
        if len(self._buffer) >= self._settings.memory_buffer_max_size:
            self._metrics.logs_failed += 1
            logger.error(f"Buffer full - oldest log dropped")
        
        self._buffer.append(log)
        self._metrics.logs_buffered = len(self._buffer)
        logger.debug(f"Log {log.event_id} buffered (total: {len(self._buffer)})")
        return False
    
    async def _flush_buffer_loop(self) -> None:
        """
        Background task to periodically flush buffer.
        
        Runs every 5 seconds while connected.
        """
        while True:
            try:
                await asyncio.sleep(5)
                if self._is_connected and self._buffer:
                    await self._flush_buffer()
            except asyncio.CancelledError:
                break
            except Exception as e:
                logger.error(f"Error in buffer flush loop: {e}")
    
    async def _flush_buffer(self) -> None:
        """
        Attempt to send all buffered logs.
        
        Stops on first failure to preserve order.
        """
        if not self._is_connected or not self._buffer:
            return
        
        flushed = 0
        while self._buffer:
            log = self._buffer[0]
            
            try:
                value = log.to_kafka_message()
                headers = [
                    ("log_type", log.log_type.value.encode("utf-8")),
                    ("source_ip", log.source_ip.encode("utf-8")),
                    ("event_id", log.event_id.encode("utf-8")),
                    ("buffered", b"true"),  # Mark as buffered
                ]
                
                await self._producer.send_and_wait(
                    self._settings.kafka_topic_normalized_logs,
                    value=value,
                    headers=headers,
                    key=log.source_ip.encode("utf-8"),
                )
                
                self._buffer.popleft()
                self._metrics.logs_sent += 1
                flushed += 1
                
            except Exception as e:
                logger.warning(f"Buffer flush interrupted: {e}")
                break
        
        if flushed:
            logger.info(f"Flushed {flushed} buffered logs ({len(self._buffer)} remaining)")


# Module-level convenience function
_service: Optional[KafkaProducerService] = None


def get_kafka_producer() -> KafkaProducerService:
    """
    Get the singleton Kafka producer instance.
    
    Returns:
        KafkaProducerService: Shared producer instance
    """
    global _service
    if _service is None:
        _service = KafkaProducerService()
    return _service
