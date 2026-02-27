"""
Real-Time Streaming Feature Engine for Module 2.

This Kafka consumer implements sliding window aggregation to transform raw log
events into numerical feature vectors suitable for Autoencoder-based anomaly detection.

Key Features Computed (Aligned with Cybersecurity ML Best Practices):
- conn_rate: Connection attempts per second (Detects: DDoS, Brute Force)
- byte_rate: Bytes transferred per second (Detects: Data Exfiltration, DDoS)
- port_entropy: Unique destination ports accessed (Detects: Port Scans, Reconnaissance)
- error_ratio: Ratio of denied/failed actions (Detects: Brute Force, Access Violations)
- avg_packet_size: Average bytes per connection (Detects: Tunneling, C2 Beacons)
- flow_duration_variance: Variance in connection durations (Detects: Scripted Attacks)

Why Sliding Windows:
- Captures temporal behavior patterns that point-in-time analysis misses
- Enables detection of attacks that span multiple connections
- Reduces noise by aggregating sparse events into meaningful features

Memory Safety:
- Strict limits on events per IP prevent memory exhaustion
- Automatic cleanup of stale IPs after configurable timeout
- CircleBuffer-like behavior when limits are reached

Reference: CICIDS2017/2018 dataset feature engineering methodology
"""

import asyncio
import json
import logging
import math
import os
import signal
import sys
import time
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, DefaultDict, Dict, List, Optional, Set

import numpy as np
import pandas as pd
import pyarrow as pa
import pyarrow.parquet as pq
from aiokafka import AIOKafkaConsumer, AIOKafkaProducer
from aiokafka.errors import KafkaConnectionError, KafkaError

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[logging.StreamHandler(sys.stdout)]
)
logger = logging.getLogger("stream_processor")


@dataclass
class EventData:
    """
    Single log event data structure.
    
    Extracted from the UnifiedLog schema in Module 1.
    """
    timestamp: float  # Unix timestamp for efficient computation
    source_ip: str
    dest_ip: Optional[str]
    port: Optional[int]
    protocol: Optional[str]
    action: str
    bytes_transferred: int
    log_type: str
    severity: int
    
    @classmethod
    def from_kafka_message(cls, data: Dict[str, Any]) -> "EventData":
        """Parse Kafka message into EventData."""
        # Parse ISO8601 timestamp to Unix timestamp
        ts_str = data.get("timestamp", "")
        try:
            if ts_str:
                dt = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
                ts = dt.timestamp()
            else:
                ts = time.time()
        except ValueError:
            ts = time.time()
        
        return cls(
            timestamp=ts,
            source_ip=data.get("source_ip", "unknown"),
            dest_ip=data.get("dest_ip"),
            port=data.get("port"),
            protocol=data.get("protocol"),
            action=data.get("action", "observed"),
            bytes_transferred=data.get("bytes_transferred", 0),
            log_type=data.get("log_type", "unknown"),
            severity=data.get("severity_numeric", 2)
        )


@dataclass
class IPSessionState:
    """
    Session state for a single IP address.
    
    Maintains a sliding window of events for real-time feature computation.
    Implements memory safety through event limits and circular buffer behavior.
    """
    timestamps: List[float] = field(default_factory=list)
    bytes_list: List[int] = field(default_factory=list)
    ports: Set[int] = field(default_factory=set)
    actions: List[str] = field(default_factory=list)
    dest_ips: Set[str] = field(default_factory=set)
    protocols: List[str] = field(default_factory=list)
    severities: List[int] = field(default_factory=list)
    event_count: int = 0
    last_seen: float = field(default_factory=time.time)
    
    def add_event(self, event: EventData, max_events: int = 10000) -> None:
        """
        Add an event to the session state with memory safety.
        
        If max_events is exceeded, removes oldest events (circular buffer behavior).
        """
        # Memory safety: remove oldest if at limit
        if len(self.timestamps) >= max_events:
            self._trim_oldest(max_events // 2)
        
        self.timestamps.append(event.timestamp)
        self.bytes_list.append(event.bytes_transferred)
        self.actions.append(event.action)
        self.protocols.append(event.protocol or "unknown")
        self.severities.append(event.severity)
        
        if event.port:
            self.ports.add(event.port)
        if event.dest_ip:
            self.dest_ips.add(event.dest_ip)
        
        self.event_count += 1
        self.last_seen = event.timestamp
    
    def _trim_oldest(self, keep_count: int) -> None:
        """Remove oldest events to maintain memory safety."""
        if len(self.timestamps) <= keep_count:
            return
        
        trim_idx = len(self.timestamps) - keep_count
        self.timestamps = self.timestamps[trim_idx:]
        self.bytes_list = self.bytes_list[trim_idx:]
        self.actions = self.actions[trim_idx:]
        self.protocols = self.protocols[trim_idx:]
        self.severities = self.severities[trim_idx:]
        
        logger.debug(f"Trimmed {trim_idx} old events to maintain memory safety")
    
    def get_window_events(self, window_start: float) -> tuple:
        """
        Get events within the current time window.
        
        Returns indices of events that fall within [window_start, now].
        """
        indices = [i for i, ts in enumerate(self.timestamps) if ts >= window_start]
        return indices


@dataclass
class FeatureVector:
    """
    Computed feature vector for a single IP session.
    
    Each feature is designed to capture specific attack patterns:
    
    - conn_rate: High values indicate DDoS or automated scanning
    - byte_rate: Abnormal values suggest data exfiltration or flooding
    - port_entropy: High values indicate port scanning reconnaissance
    - error_ratio: High values suggest brute force or access violations
    - avg_packet_size: Unusual sizes may indicate tunneling or C2
    - flow_duration_variance: Low variance suggests scripted/automated attacks
    - unique_dest_count: High values may indicate lateral movement
    - severity_mean: Elevated severity indicates ongoing threats
    """
    source_ip: str
    timestamp: str
    conn_rate: float  # Connections per second
    byte_rate: float  # Bytes per second
    port_entropy: float  # Unique ports accessed (log2 scale)
    error_ratio: float  # Denied/failed actions ratio
    avg_packet_size: float  # Average bytes per connection
    flow_duration_variance: float  # Variance in event timing
    unique_dest_count: int  # Number of unique destinations
    severity_mean: float  # Average severity level
    event_count: int  # Total events in window
    window_duration_sec: float  # Actual window duration
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for DataFrame creation."""
        return {
            'source_ip': self.source_ip,
            'timestamp': self.timestamp,
            'conn_rate': self.conn_rate,
            'byte_rate': self.byte_rate,
            'port_entropy': self.port_entropy,
            'error_ratio': self.error_ratio,
            'avg_packet_size': self.avg_packet_size,
            'flow_duration_variance': self.flow_duration_variance,
            'unique_dest_count': self.unique_dest_count,
            'severity_mean': self.severity_mean,
            'event_count': self.event_count,
            'window_duration_sec': self.window_duration_sec
        }


class FeatureEngine:
    """
    Core feature computation engine.
    
    Computes behavioral features from session state using sliding windows.
    Designed for real-time streaming with memory safety guarantees.
    """
    
    def __init__(
        self,
        window_size_sec: int = 60,
        min_events: int = 5,
        max_events_per_ip: int = 10000,
        cleanup_timeout_sec: int = 120
    ):
        """
        Initialize the feature engine.
        
        Args:
            window_size_sec: Size of sliding window in seconds
            min_events: Minimum events before computing features (cold start)
            max_events_per_ip: Maximum events to store per IP (memory safety)
            cleanup_timeout_sec: Remove IPs not seen for this duration
        """
        self.window_size_sec = window_size_sec
        self.min_events = min_events
        self.max_events_per_ip = max_events_per_ip
        self.cleanup_timeout_sec = cleanup_timeout_sec
        
        # State storage: keyed by source IP
        self.state: DefaultDict[str, IPSessionState] = defaultdict(IPSessionState)
        
        # Statistics
        self.events_processed = 0
        self.features_computed = 0
    
    def add_event(self, event: EventData) -> None:
        """Add an event to the appropriate IP session."""
        self.state[event.source_ip].add_event(event, self.max_events_per_ip)
        self.events_processed += 1
    
    def compute_features(self, current_time: Optional[float] = None) -> List[FeatureVector]:
        """
        Compute features for all active IPs.
        
        Args:
            current_time: Current timestamp (defaults to now)
            
        Returns:
            List of FeatureVector objects for IPs meeting min_events threshold
        """
        if current_time is None:
            current_time = time.time()
        
        window_start = current_time - self.window_size_sec
        features = []
        
        for ip, session in self.state.items():
            # Get events within the current window
            window_indices = session.get_window_events(window_start)
            
            # Cold start handling: skip IPs with insufficient data
            if len(window_indices) < self.min_events:
                continue
            
            # Extract window data
            window_timestamps = [session.timestamps[i] for i in window_indices]
            window_bytes = [session.bytes_list[i] for i in window_indices]
            window_actions = [session.actions[i] for i in window_indices]
            window_severities = [session.severities[i] for i in window_indices]
            
            # Compute actual window duration
            if len(window_timestamps) >= 2:
                window_duration = max(window_timestamps) - min(window_timestamps)
            else:
                window_duration = self.window_size_sec
            
            # Prevent division by zero
            window_duration = max(window_duration, 0.001)
            
            # ============================================================
            # FEATURE COMPUTATION
            # ============================================================
            
            # 1. Connection Rate (conn_rate)
            # High values indicate: DDoS attacks, brute force, automated scanning
            # Normal: < 10 conn/sec for typical users
            conn_rate = len(window_indices) / window_duration
            
            # 2. Byte Rate (byte_rate)
            # High values indicate: Data exfiltration, DDoS flooding
            # Low values with high conn_rate: Port scanning
            total_bytes = sum(window_bytes)
            byte_rate = total_bytes / window_duration
            
            # 3. Port Entropy (port_entropy)
            # Measures diversity of accessed ports (log2 scale)
            # High values (>4) indicate: Port scanning, reconnaissance
            # Port scans typically hit 100+ ports rapidly
            unique_ports = len(session.ports)
            port_entropy = math.log2(unique_ports + 1)  # +1 to avoid log(0)
            
            # 4. Error Ratio (error_ratio)
            # Ratio of denied/blocked/error actions to total
            # High values indicate: Brute force, unauthorized access attempts
            error_actions = {'deny', 'denied', 'drop', 'block', 'blocked', 
                           'reject', 'rejected', 'error', 'failed', 'failure'}
            error_count = sum(1 for a in window_actions if a.lower() in error_actions)
            error_ratio = error_count / len(window_actions) if window_actions else 0.0
            
            # 5. Average Packet Size (avg_packet_size)
            # Unusual sizes may indicate: Protocol tunneling, C2 beacons
            # Very small: Possible reconnaissance
            # Very large: Possible data exfiltration
            avg_packet_size = np.mean(window_bytes) if window_bytes else 0.0
            
            # 6. Flow Duration Variance (flow_duration_variance)
            # Low variance indicates: Scripted/automated attacks
            # High variance: Normal human behavior
            if len(window_timestamps) >= 2:
                intervals = np.diff(sorted(window_timestamps))
                flow_duration_variance = np.var(intervals) if len(intervals) > 1 else 0.0
            else:
                flow_duration_variance = 0.0
            
            # 7. Unique Destination Count
            # High values indicate: Reconnaissance, lateral movement
            unique_dest_count = len(session.dest_ips)
            
            # 8. Severity Mean
            # Elevated average indicates: Active threats, attack escalation
            severity_mean = np.mean(window_severities) if window_severities else 2.0
            
            # Create feature vector
            feature = FeatureVector(
                source_ip=ip,
                timestamp=datetime.now(timezone.utc).isoformat(),
                conn_rate=round(conn_rate, 4),
                byte_rate=round(byte_rate, 2),
                port_entropy=round(port_entropy, 4),
                error_ratio=round(error_ratio, 4),
                avg_packet_size=round(avg_packet_size, 2),
                flow_duration_variance=round(flow_duration_variance, 6),
                unique_dest_count=unique_dest_count,
                severity_mean=round(severity_mean, 2),
                event_count=len(window_indices),
                window_duration_sec=round(window_duration, 2)
            )
            
            features.append(feature)
            self.features_computed += 1
            
            logger.info(f"Computed features for IP {ip}: "
                       f"conn_rate={feature.conn_rate:.2f}, "
                       f"port_entropy={feature.port_entropy:.2f}, "
                       f"error_ratio={feature.error_ratio:.2f}")
        
        return features
    
    def cleanup_stale_sessions(self, current_time: Optional[float] = None) -> int:
        """
        Remove sessions that haven't been active recently.
        
        Prevents memory leaks by cleaning up IPs that are no longer active.
        
        Returns:
            Number of sessions removed
        """
        if current_time is None:
            current_time = time.time()
        
        cutoff = current_time - self.cleanup_timeout_sec
        stale_ips = [ip for ip, session in self.state.items() 
                     if session.last_seen < cutoff]
        
        for ip in stale_ips:
            del self.state[ip]
            logger.debug(f"Cleaned up stale session for IP: {ip}")
        
        if stale_ips:
            logger.info(f"Cleaned up {len(stale_ips)} stale sessions")
        
        return len(stale_ips)
    
    def get_stats(self) -> Dict[str, Any]:
        """Get engine statistics."""
        return {
            'active_sessions': len(self.state),
            'events_processed': self.events_processed,
            'features_computed': self.features_computed
        }


class StreamProcessor:
    """
    Main streaming processor that orchestrates Kafka consumption,
    feature computation, and output handling.
    """
    
    def __init__(
        self,
        kafka_bootstrap_servers: str = "localhost:9093",
        input_topic: str = "normalized_logs",
        output_topic: str = "ready_for_model",
        consumer_group: str = "feature-engineering-group",
        window_size_sec: int = 60,
        aggregation_interval_sec: int = 10,
        min_events: int = 5,
        max_events_per_ip: int = 10000,
        cleanup_timeout_sec: int = 120,
        data_dir: str = "./data",
        save_interval_sec: int = 30,
        inference_mode: bool = False
    ):
        """Initialize the stream processor."""
        self.kafka_bootstrap_servers = kafka_bootstrap_servers
        self.input_topic = input_topic
        self.output_topic = output_topic
        self.consumer_group = consumer_group
        self.aggregation_interval_sec = aggregation_interval_sec
        self.data_dir = Path(data_dir)
        self.save_interval_sec = save_interval_sec
        self.inference_mode = inference_mode
        
        # Initialize feature engine
        self.engine = FeatureEngine(
            window_size_sec=window_size_sec,
            min_events=min_events,
            max_events_per_ip=max_events_per_ip,
            cleanup_timeout_sec=cleanup_timeout_sec
        )
        
        # Kafka clients
        self.consumer: Optional[AIOKafkaConsumer] = None
        self.producer: Optional[AIOKafkaProducer] = None
        
        # Feature storage
        self.feature_buffer: List[Dict[str, Any]] = []
        self.last_save_time = time.time()
        self.last_aggregation_time = time.time()
        
        # Control flags
        self.running = False
        
        # Ensure data directory exists
        self.data_dir.mkdir(parents=True, exist_ok=True)
    
    async def start(self) -> None:
        """Start the stream processor."""
        logger.info(f"Starting StreamProcessor...")
        logger.info(f"  Kafka Bootstrap: {self.kafka_bootstrap_servers}")
        logger.info(f"  Input Topic: {self.input_topic}")
        logger.info(f"  Inference Mode: {self.inference_mode}")
        
        # Initialize Kafka consumer
        self.consumer = AIOKafkaConsumer(
            self.input_topic,
            bootstrap_servers=self.kafka_bootstrap_servers,
            group_id=self.consumer_group,
            auto_offset_reset="earliest",
            enable_auto_commit=True,
            value_deserializer=lambda m: json.loads(m.decode('utf-8'))
        )
        
        # Initialize producer if in inference mode
        if self.inference_mode:
            self.producer = AIOKafkaProducer(
                bootstrap_servers=self.kafka_bootstrap_servers,
                value_serializer=lambda v: json.dumps(v).encode('utf-8')
            )
            await self.producer.start()
            logger.info("Inference mode: Producer started for 'ready_for_model' topic")
        
        # Start consumer
        await self.consumer.start()
        logger.info("Kafka consumer started. Listening for messages...")
        
        self.running = True
    
    async def stop(self) -> None:
        """Stop the stream processor gracefully."""
        logger.info("Stopping StreamProcessor...")
        self.running = False
        
        # Save any remaining features
        if self.feature_buffer:
            self._save_features_to_parquet()
        
        # Stop Kafka clients
        if self.consumer:
            await self.consumer.stop()
        if self.producer:
            await self.producer.stop()
        
        logger.info("StreamProcessor stopped.")
    
    async def process(self) -> None:
        """Main processing loop."""
        if not self.consumer:
            raise RuntimeError("StreamProcessor not started. Call start() first.")
        
        try:
            async for message in self.consumer:
                if not self.running:
                    break
                
                # Parse and add event
                try:
                    event = EventData.from_kafka_message(message.value)
                    self.engine.add_event(event)
                except Exception as e:
                    logger.warning(f"Failed to parse message: {e}")
                    continue
                
                current_time = time.time()
                
                # Trigger aggregation periodically
                if current_time - self.last_aggregation_time >= self.aggregation_interval_sec:
                    await self._aggregate_and_output(current_time)
                    self.last_aggregation_time = current_time
                
                # Save features periodically
                if current_time - self.last_save_time >= self.save_interval_sec:
                    self._save_features_to_parquet()
                    self.last_save_time = current_time
                
                # Cleanup stale sessions
                self.engine.cleanup_stale_sessions(current_time)
        
        except asyncio.CancelledError:
            logger.info("Processing cancelled")
        except Exception as e:
            logger.error(f"Processing error: {e}", exc_info=True)
            raise
    
    async def _aggregate_and_output(self, current_time: float) -> None:
        """Compute features and handle output."""
        features = self.engine.compute_features(current_time)
        
        if not features:
            return
        
        # Add to buffer for batch saving
        for f in features:
            self.feature_buffer.append(f.to_dict())
        
        # In inference mode, send to Kafka
        if self.inference_mode and self.producer:
            for f in features:
                feature_dict = f.to_dict()
                await self.producer.send_and_wait(
                    self.output_topic,
                    value=feature_dict
                )
            logger.info(f"Sent {len(features)} feature vectors to '{self.output_topic}'")
    
    def _save_features_to_parquet(self) -> None:
        """Save buffered features to Parquet file."""
        if not self.feature_buffer:
            return
        
        df = pd.DataFrame(self.feature_buffer)
        parquet_path = self.data_dir / "features_raw.parquet"
        
        # Append to existing file or create new
        if parquet_path.exists():
            existing_df = pd.read_parquet(parquet_path)
            df = pd.concat([existing_df, df], ignore_index=True)
        
        df.to_parquet(parquet_path, index=False, engine='pyarrow')
        logger.info(f"Saved {len(self.feature_buffer)} features to {parquet_path} "
                   f"(total: {len(df)} rows)")
        
        self.feature_buffer = []


async def main():
    """Main entry point."""
    import argparse
    
    parser = argparse.ArgumentParser(description="Real-Time Feature Engineering Engine")
    parser.add_argument("--kafka-servers", default=os.getenv("KAFKA_BOOTSTRAP_SERVERS", "localhost:9093"),
                       help="Kafka bootstrap servers")
    parser.add_argument("--input-topic", default=os.getenv("KAFKA_INPUT_TOPIC", "normalized_logs"),
                       help="Input Kafka topic")
    parser.add_argument("--output-topic", default=os.getenv("KAFKA_OUTPUT_TOPIC", "ready_for_model"),
                       help="Output Kafka topic for inference")
    parser.add_argument("--window-size", type=int, default=60,
                       help="Sliding window size in seconds")
    parser.add_argument("--aggregation-interval", type=int, default=10,
                       help="Feature computation interval in seconds")
    parser.add_argument("--data-dir", default="./data",
                       help="Directory for storing Parquet files")
    parser.add_argument("--inference", action="store_true",
                       help="Enable inference mode (send to Kafka)")
    args = parser.parse_args()
    
    # Create processor
    processor = StreamProcessor(
        kafka_bootstrap_servers=args.kafka_servers,
        input_topic=args.input_topic,
        output_topic=args.output_topic,
        window_size_sec=args.window_size,
        aggregation_interval_sec=args.aggregation_interval,
        data_dir=args.data_dir,
        inference_mode=args.inference
    )
    
    # Setup signal handlers
    loop = asyncio.get_event_loop()
    
    async def shutdown():
        await processor.stop()
        loop.stop()
    
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, lambda: asyncio.create_task(shutdown()))
        except NotImplementedError:
            # Windows doesn't support add_signal_handler
            pass
    
    try:
        await processor.start()
        await processor.process()
    except KeyboardInterrupt:
        logger.info("Interrupted by user")
    finally:
        await processor.stop()


if __name__ == "__main__":
    asyncio.run(main())
