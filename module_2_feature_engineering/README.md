# Module 2: Real-Time Feature Engineering & Session Aggregation

## Overview

This module transforms raw log streams from Kafka into numerical feature vectors that capture behavioral patterns required by the Autoencoder anomaly detection model (Module 3).

## Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                     Module 2 Pipeline                           │
├─────────────────────────────────────────────────────────────────┤
│                                                                 │
│  Kafka (normalized_logs)                                        │
│         │                                                       │
│         ▼                                                       │
│  ┌──────────────────────────────────────┐                      │
│  │     Stream Processor                 │                      │
│  │  ┌────────────────────────────────┐  │                      │
│  │  │   Sliding Window Buffer        │  │                      │
│  │  │   (Per-IP Session State)       │  │                      │
│  │  └────────────────────────────────┘  │                      │
│  │  ┌────────────────────────────────┐  │                      │
│  │  │   Feature Computation          │  │                      │
│  │  │   - conn_rate                  │  │                      │
│  │  │   - byte_rate                  │  │                      │
│  │  │   - port_entropy               │  │                      │
│  │  │   - error_ratio                │  │                      │
│  │  │   - avg_packet_size            │  │                      │
│  │  │   - flow_duration_variance     │  │                      │
│  │  └────────────────────────────────┘  │                      │
│  └──────────────────────────────────────┘                      │
│         │                        │                              │
│         ▼                        ▼                              │
│  features_raw.parquet    Kafka (ready_for_model)               │
│         │                   [Inference Mode]                    │
│         ▼                                                       │
│  ┌──────────────────────────────────────┐                      │
│  │     Preprocessor                     │                      │
│  │   - Clean & Validate                 │                      │
│  │   - Impute Missing Values            │                      │
│  │   - StandardScaler (μ=0, σ=1)       │                      │
│  └──────────────────────────────────────┘                      │
│         │                                                       │
│         ▼                                                       │
│  features_scaled.npy  ──────────►  Module 3 (Autoencoder)      │
│  scaler.pkl                                                     │
│                                                                 │
└─────────────────────────────────────────────────────────────────┘
```

## Features Computed

| Feature | Description | Attack Detection |
|---------|-------------|------------------|
| `conn_rate` | Connections per second | DDoS, Brute Force, Scanning |
| `byte_rate` | Bytes transferred per second | Data Exfiltration, DDoS |
| `port_entropy` | log₂(unique ports + 1) | Port Scans, Reconnaissance |
| `error_ratio` | Denied/failed actions ratio | Brute Force, Auth Attacks |
| `avg_packet_size` | Mean bytes per connection | Tunneling, C2 Beacons |
| `flow_duration_variance` | Variance in event timing | Automated/Scripted Attacks |
| `unique_dest_count` | Unique destination IPs | Lateral Movement |
| `severity_mean` | Average severity level | Active Threat Escalation |

## Directory Structure

```
module_2_feature_engineering/
├── app/
│   ├── __init__.py
│   ├── config.py              # Configuration management
│   ├── stream_processor.py    # Kafka consumer + feature engine
│   └── preprocessor.py        # Data cleaning + scaling
├── scripts/
│   └── simulate_attack_traffic.py  # Attack traffic generator
├── data/                      # Output directory
│   ├── features_raw.parquet   # Raw computed features
│   ├── features_scaled.npy    # Scaled feature matrix
│   ├── scaler.pkl            # Fitted StandardScaler
│   └── feature_names.txt     # Feature column names
├── tests/
├── Dockerfile
├── requirements.txt
└── README.md
```

## Quick Start

### 1. Start the Full Stack

```bash
cd module_1_ingestion
docker-compose up --build -d
```

This starts:
- Zookeeper
- Kafka
- FastAPI Ingestion Service (Module 1)
- Feature Engineering Service (Module 2)

### 2. Verify Services are Running

```bash
docker-compose ps
docker-compose logs -f feature-engineer
```

### 3. Generate Traffic

**Option A: Replay existing CSV data**
```bash
python scripts/log_replayer.py --file data/02-15-2018.csv --type flow --rate 50
```

**Option B: Simulate attack traffic**
```bash
cd ../module_2_feature_engineering
pip install httpx
python scripts/simulate_attack_traffic.py --all
```

### 4. Check Features

```bash
# View raw features
python -c "
import pandas as pd
df = pd.read_parquet('data/features_raw.parquet')
print(f'Shape: {df.shape}')
print(df.head())
print(df.describe())
"
```

### 5. Run Preprocessing

```bash
python -m app.preprocessor --data-dir ./data
```

### 6. Verify Scaled Output

```bash
python -c "
import numpy as np
X = np.load('data/features_scaled.npy')
print(f'Shape: {X.shape}')
print(f'Mean: {X.mean():.6f} (should be ~0)')
print(f'Std: {X.std():.6f} (should be ~1)')
"
```

## Running Locally (Without Docker)

### 1. Install Dependencies

```bash
pip install -r requirements.txt
```

### 2. Start Stream Processor

```bash
python -m app.stream_processor \
    --kafka-servers localhost:9093 \
    --input-topic normalized_logs \
    --window-size 60 \
    --aggregation-interval 10 \
    --data-dir ./data
```

### 3. For Inference Mode (Real-Time)

```bash
python -m app.stream_processor \
    --kafka-servers localhost:9093 \
    --inference
```

This will send computed features to the `ready_for_model` Kafka topic.

## Configuration

### Environment Variables

| Variable | Default | Description |
|----------|---------|-------------|
| `KAFKA_BOOTSTRAP_SERVERS` | `localhost:9093` | Kafka broker address |
| `KAFKA_INPUT_TOPIC` | `normalized_logs` | Input topic name |
| `KAFKA_OUTPUT_TOPIC` | `ready_for_model` | Output topic for inference |
| `WINDOW_SIZE_SEC` | `60` | Sliding window size (seconds) |
| `AGGREGATION_INTERVAL_SEC` | `10` | Feature computation interval |
| `MIN_EVENTS_THRESHOLD` | `5` | Min events before computing features |
| `CLEANUP_TIMEOUT_SEC` | `120` | Stale session cleanup timeout |
| `MAX_EVENTS_PER_IP` | `10000` | Memory safety limit per IP |
| `SAVE_INTERVAL_SEC` | `30` | Parquet save interval |
| `INFERENCE_MODE` | `false` | Enable Kafka output |

## Attack Detection Examples

### Port Scan Detection
Expected features for attacker IP:
- `port_entropy` > 6.0 (many unique ports)
- `conn_rate` > 10/sec (rapid connections)
- `avg_packet_size` < 100 (small probe packets)

### DDoS Detection
Expected features:
- `byte_rate` > 100000 (massive throughput)
- `conn_rate` > 50/sec (flood of connections)

### Brute Force Detection
Expected features:
- `error_ratio` > 0.9 (most attempts fail)
- `conn_rate` > 5/sec (rapid attempts)

### Data Exfiltration Detection
Expected features:
- `byte_rate` > 500000 (large transfers)
- `avg_packet_size` > 10000 (big packets)
- `unique_dest_count` = 1 (single C2 server)

## Output Files

### `features_raw.parquet`
Raw computed features with timestamps and source IPs.

### `features_scaled.npy`
NumPy array with StandardScaler-normalized features ready for Autoencoder.

### `scaler.pkl`
Pickled StandardScaler object for transforming new data during inference.

### `feature_names.txt`
List of feature column names in order.

## Module 2 Complete ✓

Data is scaled and ready for Autoencoder (Module 3).

## Troubleshooting

### No features being computed
- Ensure Kafka has data: `docker exec ids-kafka kafka-console-consumer --bootstrap-server localhost:9092 --topic normalized_logs --from-beginning --max-messages 5`
- Check MIN_EVENTS_THRESHOLD (default 5)

### Memory issues
- Reduce MAX_EVENTS_PER_IP
- Increase CLEANUP_TIMEOUT_SEC frequency

### Kafka connection errors
- Verify Kafka is running: `docker-compose ps kafka`
- Check bootstrap server address matches your setup
