"""
Production Inference Service for Anomaly Detection
===================================================
This module provides a production-ready class for real-time anomaly detection.
It will be imported by the FastAPI service in Module 4.

Usage:
------
from app.inference import AnomalyDetector

detector = AnomalyDetector()
result = detector.detect(feature_vector)
# result = {
#     "is_anomaly": True/False,
#     "anomaly_score": 0.0523,
#     "threshold": 0.0432,
#     "severity": "HIGH/MEDIUM/LOW",
#     "confidence": 0.89
# }

Severity Levels:
- LOW: score > threshold but < 1.5x threshold
- MEDIUM: score >= 1.5x threshold but < 2x threshold  
- HIGH: score >= 2x threshold

Author: Module 3 - Anomaly Detection Pipeline
"""

import numpy as np
import json
import os
from pathlib import Path
from typing import Dict, List, Optional, Union
import logging

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


class AnomalyDetector:
    """
    Production-ready anomaly detector using trained autoencoder.
    
    This class loads the trained model and threshold configuration
    to perform real-time anomaly detection on incoming feature vectors.
    
    The autoencoder was trained ONLY on benign traffic, so anomalies
    (including zero-day attacks) produce high reconstruction errors.
    """
    
    def __init__(
        self,
        models_dir: Optional[str] = None,
        config_dir: Optional[str] = None
    ):
        """
        Initialize the anomaly detector.
        
        Args:
            models_dir: Path to directory containing model weights
            config_dir: Path to directory containing configuration files
        """
        # Default paths relative to module structure
        if models_dir is None:
            models_dir = str(Path(__file__).parent.parent / "models")
        if config_dir is None:
            config_dir = str(Path(__file__).parent.parent / "config")
        
        self.models_dir = models_dir
        self.config_dir = config_dir
        
        # Will be loaded on first use (lazy loading)
        self._model = None
        self._threshold = None
        self._feature_names = None
        self._config = None
        
        self._is_loaded = False
    
    def _load_model(self):
        """Load the trained autoencoder model."""
        # Handle both direct execution and module import scenarios
        try:
            from app.model import AnomalyAutoencoder
        except ModuleNotFoundError:
            from model import AnomalyAutoencoder
        
        model_path = os.path.join(self.models_dir, "autoencoder.weights.h5")
        config_path = os.path.join(self.config_dir, "model_config.json")
        
        if not os.path.exists(model_path):
            raise FileNotFoundError(f"Model not found: {model_path}")
        if not os.path.exists(config_path):
            raise FileNotFoundError(f"Config not found: {config_path}")
        
        self._model = AnomalyAutoencoder.load(model_path, config_path)
        logger.info(f"Model loaded from: {model_path}")
    
    def _load_threshold(self):
        """Load the threshold configuration."""
        threshold_path = os.path.join(self.config_dir, "threshold.json")
        
        if not os.path.exists(threshold_path):
            raise FileNotFoundError(f"Threshold not found: {threshold_path}")
        
        with open(threshold_path, 'r') as f:
            self._config = json.load(f)
        
        self._threshold = self._config['threshold']
        logger.info(f"Threshold loaded: {self._threshold:.6f}")
    
    def _load_feature_names(self):
        """Load feature names for validation."""
        feature_path = os.path.join(self.config_dir, "feature_names.json")
        
        if os.path.exists(feature_path):
            with open(feature_path, 'r') as f:
                data = json.load(f)
            self._feature_names = data.get('features', [])
            logger.info(f"Feature names loaded: {len(self._feature_names)} features")
        else:
            self._feature_names = []
            logger.warning("Feature names not found, skipping validation")
    
    def load(self):
        """
        Explicitly load all components.
        
        Call this to preload the model and configuration.
        If not called, components are loaded lazily on first detection.
        """
        self._load_model()
        self._load_threshold()
        self._load_feature_names()
        self._is_loaded = True
        logger.info("AnomalyDetector fully loaded and ready")
    
    def _ensure_loaded(self):
        """Ensure all components are loaded before detection."""
        if not self._is_loaded:
            self.load()
    
    def _calculate_severity(self, score: float, threshold: float) -> str:
        """
        Determine severity level based on anomaly score.
        
        Severity Levels:
        - LOW: score > threshold but < 1.5x threshold
        - MEDIUM: score >= 1.5x threshold but < 2x threshold
        - HIGH: score >= 2x threshold
        - NORMAL: score <= threshold (not an anomaly)
        
        Args:
            score: Reconstruction error (anomaly score)
            threshold: Detection threshold
            
        Returns:
            Severity level string
        """
        if score <= threshold:
            return "NORMAL"
        elif score < threshold * 1.5:
            return "LOW"
        elif score < threshold * 2.0:
            return "MEDIUM"
        else:
            return "HIGH"
    
    def _calculate_confidence(self, score: float, threshold: float) -> float:
        """
        Calculate detection confidence.
        
        For anomalies: How far above threshold (capped at 1.0)
        For normal: How far below threshold (capped at 1.0)
        
        Args:
            score: Reconstruction error
            threshold: Detection threshold
            
        Returns:
            Confidence score between 0 and 1
        """
        if score > threshold:
            # Anomaly confidence based on how far above threshold
            confidence = min(1.0, (score - threshold) / threshold)
        else:
            # Normal confidence based on how far below threshold
            confidence = min(1.0, (threshold - score) / threshold)
        
        return confidence
    
    def detect(self, feature_vector: Union[np.ndarray, List[float]]) -> Dict:
        """
        Detect if a feature vector represents an anomaly.
        
        This is the main inference method for production use.
        
        Args:
            feature_vector: Feature vector of shape (n_features,) or (1, n_features)
                           Must have same features as training data
        
        Returns:
            dict: Detection result with keys:
                - is_anomaly: bool (True if anomaly detected)
                - anomaly_score: float (reconstruction error)
                - threshold: float (current threshold)
                - severity: str (NORMAL/LOW/MEDIUM/HIGH)
                - confidence: float (0-1, detection confidence)
        """
        self._ensure_loaded()
        
        # Convert to numpy array if needed
        if isinstance(feature_vector, list):
            feature_vector = np.array(feature_vector)
        
        # Ensure 2D shape for model
        if feature_vector.ndim == 1:
            feature_vector = feature_vector.reshape(1, -1)
        
        # Validate feature count
        expected_features = self._model.input_dim
        if feature_vector.shape[1] != expected_features:
            raise ValueError(
                f"Expected {expected_features} features, got {feature_vector.shape[1]}"
            )
        
        # Calculate reconstruction error (anomaly score)
        anomaly_score = self._model.get_reconstruction_error(feature_vector)[0]
        
        # Determine if anomaly
        is_anomaly = anomaly_score > self._threshold
        
        # Calculate severity and confidence
        severity = self._calculate_severity(anomaly_score, self._threshold)
        confidence = self._calculate_confidence(anomaly_score, self._threshold)
        
        return {
            "is_anomaly": bool(is_anomaly),
            "anomaly_score": float(anomaly_score),
            "threshold": float(self._threshold),
            "severity": severity,
            "confidence": float(confidence)
        }
    
    def detect_batch(self, feature_vectors: np.ndarray) -> List[Dict]:
        """
        Detect anomalies in a batch of feature vectors.
        
        Args:
            feature_vectors: Array of shape (n_samples, n_features)
        
        Returns:
            List of detection results (same format as detect())
        """
        self._ensure_loaded()
        
        # Calculate all reconstruction errors at once
        errors = self._model.get_reconstruction_error(feature_vectors)
        
        # Generate results for each sample
        results = []
        for error in errors:
            is_anomaly = error > self._threshold
            severity = self._calculate_severity(error, self._threshold)
            confidence = self._calculate_confidence(error, self._threshold)
            
            results.append({
                "is_anomaly": bool(is_anomaly),
                "anomaly_score": float(error),
                "threshold": float(self._threshold),
                "severity": severity,
                "confidence": float(confidence)
            })
        
        return results
    
    def get_stats(self) -> Dict:
        """
        Get detector statistics and configuration.
        
        Returns:
            dict: Detector configuration and stats
        """
        self._ensure_loaded()
        
        return {
            "threshold": float(self._threshold),
            "threshold_method": self._config.get('method', 'unknown'),
            "input_features": self._model.input_dim,
            "feature_names": self._feature_names,
            "model_path": os.path.join(self.models_dir, "autoencoder.weights.h5"),
            "config_path": os.path.join(self.config_dir, "model_config.json")
        }
    
    def update_threshold(self, new_threshold: float) -> None:
        """
        Update the detection threshold.
        
        Useful for runtime threshold tuning based on operations feedback.
        
        Args:
            new_threshold: New threshold value
        """
        old_threshold = self._threshold
        self._threshold = new_threshold
        logger.info(f"Threshold updated: {old_threshold:.6f} -> {new_threshold:.6f}")


# Convenience function for quick detection
def detect_anomaly(feature_vector: Union[np.ndarray, List[float]]) -> Dict:
    """
    Quick anomaly detection using default configuration.
    
    Creates a new detector instance each time. For production use,
    create a persistent AnomalyDetector instance instead.
    
    Args:
        feature_vector: Feature vector to analyze
        
    Returns:
        Detection result dictionary
    """
    detector = AnomalyDetector()
    return detector.detect(feature_vector)


if __name__ == "__main__":
    # Test the inference service
    print("=" * 60)
    print("TESTING ANOMALY DETECTOR INFERENCE SERVICE")
    print("=" * 60)
    
    try:
        # Initialize detector
        detector = AnomalyDetector()
        detector.load()
        
        # Get stats
        stats = detector.get_stats()
        print(f"\nDetector Configuration:")
        print(f"  Threshold: {stats['threshold']:.6f}")
        print(f"  Features: {stats['input_features']}")
        print(f"  Feature names: {stats['feature_names']}")
        
        # Test with random data (should be detected as anomaly or normal)
        print("\nTesting with random feature vectors...")
        
        # Create some test vectors
        np.random.seed(42)
        
        # Test normal-ish input (small values)
        normal_input = np.random.randn(10) * 0.1
        result = detector.detect(normal_input)
        print(f"\nNormal-ish input result:")
        print(f"  Is Anomaly: {result['is_anomaly']}")
        print(f"  Score: {result['anomaly_score']:.6f}")
        print(f"  Threshold: {result['threshold']:.6f}")
        print(f"  Severity: {result['severity']}")
        print(f"  Confidence: {result['confidence']:.2f}")
        
        # Test anomalous input (large/unusual values)
        anomaly_input = np.random.randn(10) * 5
        result = detector.detect(anomaly_input)
        print(f"\nAnomalous input result:")
        print(f"  Is Anomaly: {result['is_anomaly']}")
        print(f"  Score: {result['anomaly_score']:.6f}")
        print(f"  Threshold: {result['threshold']:.6f}")
        print(f"  Severity: {result['severity']}")
        print(f"  Confidence: {result['confidence']:.2f}")
        
        # Batch detection test
        print("\nTesting batch detection...")
        batch = np.random.randn(5, 10)
        results = detector.detect_batch(batch)
        for i, r in enumerate(results):
            print(f"  Sample {i+1}: {'ANOMALY' if r['is_anomaly'] else 'NORMAL'} "
                  f"(score={r['anomaly_score']:.4f}, severity={r['severity']})")
        
        print("\n" + "=" * 60)
        print("INFERENCE SERVICE TEST COMPLETE")
        print("=" * 60)
        
    except FileNotFoundError as e:
        print(f"\nModel not yet trained: {e}")
        print("Run the training pipeline first:")
        print("  python scripts/prepare_data.py")
        print("  python scripts/train_model.py")
