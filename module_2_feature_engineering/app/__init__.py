"""
Module 2: Real-Time Feature Engineering & Session Aggregation

This module transforms raw log streams from Kafka into numerical feature vectors
that capture behavioral patterns for the Autoencoder anomaly detection model.

Components:
- stream_processor.py: Kafka consumer with sliding window aggregation
- preprocessor.py: Data cleaning, imputation, and scaling
- config.py: Configuration management
"""

__version__ = "1.0.0"
