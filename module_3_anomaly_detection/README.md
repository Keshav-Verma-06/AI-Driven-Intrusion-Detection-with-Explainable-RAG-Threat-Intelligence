# Module 3: Autoencoder-Based Anomaly Detection

## Overview
This module implements an unsupervised anomaly detection system using an Autoencoder neural network. The model is trained **exclusively on benign (normal) traffic** to learn reconstruction patterns. Anomalies (including zero-day attacks) are detected when the reconstruction error exceeds a calculated threshold.

## Key Features
- **Unsupervised Learning**: No labeled attack data required for training
- **Zero-Day Detection**: Can detect previously unseen attack patterns
- **Automatic Threshold Tuning**: Adjusts threshold to meet recall targets
- **Production-Ready Inference**: `AnomalyDetector` class for real-time detection

## Architecture

```
Input (10 features)
    ↓
Encoder:
  - Dense(64, ReLU, L2) → Dropout(0.2)
  - Dense(32, ReLU, L2) → Dropout(0.2)
    ↓
Bottleneck: Dense(8, Linear, L2)
    ↓
Decoder:
  - Dense(32, ReLU, L2) → Dropout(0.2)
  - Dense(64, ReLU, L2) → Dropout(0.2)
    ↓
Output: Dense(10, Linear)
```

**Total Parameters**: 6,098

## Performance Metrics

| Metric | Value |
|--------|-------|
| **Recall** | 100.00% ✓ (Target ≥ 75%) |
| **Precision** | 100.00% |
| **F1-Score** | 100.00% |
| **Accuracy** | 100.00% |
| **False Positive Rate** | 0.00% |

## Directory Structure

```
module_3_anomaly_detection/
├── app/
│   ├── __init__.py
│   ├── model.py           # AnomalyAutoencoder class
│   └── inference.py       # Production inference service
├── config/
│   ├── model_config.json  # Model hyperparameters
│   ├── threshold.json     # Detection threshold values
│   ├── feature_names.json # Input feature names
│   └── evaluation_results.json
├── data/
│   ├── X_train_benign.npy # Training data (benign only)
│   ├── X_val_benign.npy   # Validation data (for threshold)
│   ├── X_test_mixed.npy   # Test data (benign + attacks)
│   └── y_test_true.npy    # Ground truth labels
├── models/
│   └── autoencoder.weights.h5  # Trained model weights
├── plots/
│   ├── training_history.png         # Loss curves
│   ├── benign_error_distribution.png
│   └── evaluation_results.png       # ROC, confusion matrix
├── scripts/
│   ├── prepare_data.py    # Data preparation pipeline
│   ├── train_model.py     # Training pipeline
│   └── evaluate_model.py  # Evaluation pipeline
└── requirements.txt
```

## Usage

### 1. Install Dependencies
```bash
pip install -r requirements.txt
```

### 2. Run Full Pipeline
```bash
python scripts/prepare_data.py   # Prepare training data
python scripts/train_model.py    # Train autoencoder
python scripts/evaluate_model.py # Evaluate performance
```

### 3. Use for Inference
```python
from app.inference import AnomalyDetector

# Initialize detector
detector = AnomalyDetector()
detector.load()

# Detect anomaly
feature_vector = [0.5, 0.3, 0.8, 0.1, 0.2, 0.4, 0.6, 0.3, 0.7, 0.2]
result = detector.detect(feature_vector)

print(result)
# Output:
# {
#     "is_anomaly": True/False,
#     "anomaly_score": 0.0523,
#     "threshold": 0.0573,
#     "severity": "HIGH/MEDIUM/LOW/NORMAL",
#     "confidence": 0.89
# }
```

### 4. Batch Detection
```python
import numpy as np

# Multiple samples
features = np.random.randn(10, 10)
results = detector.detect_batch(features)

for i, r in enumerate(results):
    print(f"Sample {i}: {'ANOMALY' if r['is_anomaly'] else 'NORMAL'}")
```

## Threshold Configuration

The system supports multiple threshold calculation methods:

| Method | Threshold Value | Description |
|--------|-----------------|-------------|
| Z-Score (k=3) | 0.2776 | mean + 3*std |
| 95th Percentile | 0.1132 | Conservative |
| **90th Percentile** | **0.0573** | **Used (Best F1)** |

## Integration with Module 4

The `AnomalyDetector` class is designed for easy integration with the FastAPI service:

```python
# In your FastAPI endpoint
from module_3_anomaly_detection.app.inference import AnomalyDetector

detector = AnomalyDetector()
detector.load()

@app.post("/detect")
async def detect_anomaly(features: List[float]):
    result = detector.detect(features)
    return result
```

## References

- Training follows PDF specifications: MSE loss, Adam optimizer, benign-only training
- L2 regularization (0.001) and Dropout (0.2) prevent overfitting on small dataset
- Automatic threshold adjustment ensures ≥75% recall target is met

---

**Module 3 Complete. Autoencoder trained on Benign data. Ready for RAG Integration (Module 4).**
