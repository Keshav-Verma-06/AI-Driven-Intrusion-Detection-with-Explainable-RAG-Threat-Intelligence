"""
Autoencoder Model for Anomaly Detection
========================================
This module implements an Autoencoder neural network designed to learn
patterns of BENIGN (normal) network traffic only.

Architecture (per PDF specifications):
--------------------------------------
Encoder: Input → Dense(64, ReLU) → Dense(32, ReLU) → Bottleneck(8, Linear)
Decoder: Bottleneck → Dense(32, ReLU) → Dense(64, ReLU) → Output(Input_dim, Linear)

Key Design Decisions:
- Training on benign data ONLY allows detection of zero-day attacks
- MSE loss measures reconstruction quality
- Adam optimizer with learning rate 0.001
- L2 regularization + Dropout to prevent overfitting on small dataset (N=133)

Author: Module 3 - Anomaly Detection Pipeline
"""

import numpy as np
import tensorflow as tf
from tensorflow.keras import Model, Sequential
from tensorflow.keras.layers import Dense, Dropout, Input
from tensorflow.keras.regularizers import l2
from tensorflow.keras.callbacks import EarlyStopping, ReduceLROnPlateau
from tensorflow.keras.optimizers import Adam
from typing import Tuple, Optional
import json
import os


# Reproducibility
tf.random.set_seed(42)
np.random.seed(42)


class AnomalyAutoencoder:
    """
    Autoencoder for unsupervised anomaly detection.
    
    Trained ONLY on benign data to learn normal traffic patterns.
    Anomalies (attacks) are detected when reconstruction error exceeds
    a threshold calculated on a held-out benign validation set.
    
    This approach enables detection of zero-day attacks that the model
    has never seen during training.
    """
    
    def __init__(
        self,
        input_dim: int = 10,
        latent_dim: int = 8,
        l2_reg: float = 0.001,
        dropout_rate: float = 0.2,
        learning_rate: float = 0.001
    ):
        """
        Initialize the Autoencoder architecture.
        
        Args:
            input_dim: Number of input features (default: 10)
            latent_dim: Bottleneck dimension (compression target)
            l2_reg: L2 regularization strength (prevents overfitting)
            dropout_rate: Dropout rate for regularization
            learning_rate: Adam optimizer learning rate
        """
        self.input_dim = input_dim
        self.latent_dim = latent_dim
        self.l2_reg = l2_reg
        self.dropout_rate = dropout_rate
        self.learning_rate = learning_rate
        
        self.model: Optional[Model] = None
        self.encoder: Optional[Model] = None
        self.decoder: Optional[Model] = None
        self.history = None
        
    def build(self) -> Model:
        """
        Construct the autoencoder architecture.
        
        Architecture follows PDF specifications:
        - Encoder compresses input to latent space
        - Decoder reconstructs from latent space
        - L2 + Dropout prevent overfitting on small dataset
        
        Returns:
            Compiled Keras Model
        """
        # Input layer
        inputs = Input(shape=(self.input_dim,), name='input_layer')
        
        # ===============================
        # ENCODER (Compression Path)
        # ===============================
        # Layer 1: 64 units with ReLU + regularization
        x = Dense(
            64,
            activation='relu',
            kernel_regularizer=l2(self.l2_reg),
            name='encoder_dense_1'
        )(inputs)
        x = Dropout(self.dropout_rate, name='encoder_dropout_1')(x)
        
        # Layer 2: 32 units with ReLU + regularization
        x = Dense(
            32,
            activation='relu',
            kernel_regularizer=l2(self.l2_reg),
            name='encoder_dense_2'
        )(x)
        x = Dropout(self.dropout_rate, name='encoder_dropout_2')(x)
        
        # BOTTLENECK: Latent space representation
        # Linear activation to allow any value range
        # This forces the network to compress information
        latent = Dense(
            self.latent_dim,
            activation='linear',
            kernel_regularizer=l2(self.l2_reg),
            name='bottleneck'
        )(x)
        
        # ===============================
        # DECODER (Reconstruction Path)
        # ===============================
        # Layer 1: 32 units with ReLU + regularization
        x = Dense(
            32,
            activation='relu',
            kernel_regularizer=l2(self.l2_reg),
            name='decoder_dense_1'
        )(latent)
        x = Dropout(self.dropout_rate, name='decoder_dropout_1')(x)
        
        # Layer 2: 64 units with ReLU + regularization
        x = Dense(
            64,
            activation='relu',
            kernel_regularizer=l2(self.l2_reg),
            name='decoder_dense_2'
        )(x)
        x = Dropout(self.dropout_rate, name='decoder_dropout_2')(x)
        
        # OUTPUT: Reconstruct to original dimension
        # Linear activation to match scaled input range
        outputs = Dense(
            self.input_dim,
            activation='linear',
            name='output_layer'
        )(x)
        
        # Build full autoencoder
        self.model = Model(inputs=inputs, outputs=outputs, name='AnomalyAutoencoder')
        
        # Compile with MSE loss and Adam optimizer (per PDF specs)
        self.model.compile(
            optimizer=Adam(learning_rate=self.learning_rate),
            loss='mse',
            metrics=['mae']
        )
        
        # Build encoder submodel for latent space visualization
        self.encoder = Model(inputs=inputs, outputs=latent, name='Encoder')
        
        print("\n" + "=" * 60)
        print("AUTOENCODER ARCHITECTURE")
        print("=" * 60)
        self.model.summary()
        print("=" * 60)
        
        return self.model
    
    def train(
        self,
        X_train: np.ndarray,
        X_val: np.ndarray,
        epochs: int = 100,
        batch_size: int = 16,
        patience: int = 10,
        verbose: int = 1
    ) -> dict:
        """
        Train the autoencoder on BENIGN data only.
        
        Critical: This method should ONLY receive benign (normal) traffic.
        The model learns to reconstruct normal patterns. Attacks will
        produce high reconstruction errors.
        
        Args:
            X_train: Training data (BENIGN ONLY)
            X_val: Validation data (BENIGN ONLY for early stopping)
            epochs: Maximum training epochs
            batch_size: Mini-batch size
            patience: Early stopping patience
            verbose: Training verbosity level
            
        Returns:
            Training history dictionary
        """
        if self.model is None:
            raise ValueError("Model not built. Call build() first.")
        
        print("\n" + "=" * 60)
        print("TRAINING AUTOENCODER ON BENIGN DATA ONLY")
        print("=" * 60)
        print(f"Training samples: {len(X_train)}")
        print(f"Validation samples: {len(X_val)}")
        print(f"Epochs: {epochs}, Batch size: {batch_size}")
        print("Key: Model will learn to reconstruct NORMAL patterns only.")
        print("=" * 60 + "\n")
        
        # Callbacks for training optimization
        callbacks = [
            # Stop if validation loss doesn't improve
            EarlyStopping(
                monitor='val_loss',
                patience=patience,
                restore_best_weights=True,
                verbose=1
            ),
            # Reduce learning rate on plateau
            ReduceLROnPlateau(
                monitor='val_loss',
                factor=0.5,
                patience=5,
                min_lr=1e-6,
                verbose=1
            )
        ]
        
        # For autoencoder, target = input (reconstruction task)
        self.history = self.model.fit(
            X_train, X_train,  # Input = Target
            validation_data=(X_val, X_val),
            epochs=epochs,
            batch_size=batch_size,
            callbacks=callbacks,
            verbose=verbose
        )
        
        return self.history.history
    
    def get_reconstruction_error(self, X: np.ndarray) -> np.ndarray:
        """
        Calculate per-sample reconstruction error (MSE).
        
        This is the core anomaly score. High error = likely anomaly.
        
        Args:
            X: Input data to reconstruct
            
        Returns:
            Array of MSE values, one per sample
        """
        if self.model is None:
            raise ValueError("Model not built. Call build() first.")
        
        # Get reconstructions
        X_reconstructed = self.model.predict(X, verbose=0)
        
        # Calculate MSE per sample
        mse = np.mean(np.square(X - X_reconstructed), axis=1)
        
        return mse
    
    def get_latent_representation(self, X: np.ndarray) -> np.ndarray:
        """
        Get the latent space representation of input data.
        
        Useful for visualization and understanding what the model learned.
        
        Args:
            X: Input data
            
        Returns:
            Latent space vectors
        """
        if self.encoder is None:
            raise ValueError("Encoder not built. Call build() first.")
        
        return self.encoder.predict(X, verbose=0)
    
    def save(self, model_path: str, config_path: str):
        """
        Save model weights and configuration.
        
        Args:
            model_path: Path to save model weights (.weights.h5)
            config_path: Path to save configuration (.json)
        """
        if self.model is None:
            raise ValueError("Model not built. Call build() first.")
        
        # Ensure correct extension for Keras 3.x
        if not model_path.endswith('.weights.h5'):
            model_path = model_path.replace('.h5', '.weights.h5')
        
        # Save weights
        self.model.save_weights(model_path)
        print(f"Model weights saved to: {model_path}")
        
        # Save configuration
        config = {
            "input_dim": self.input_dim,
            "latent_dim": self.latent_dim,
            "l2_reg": self.l2_reg,
            "dropout_rate": self.dropout_rate,
            "learning_rate": self.learning_rate
        }
        
        with open(config_path, 'w') as f:
            json.dump(config, f, indent=2)
        print(f"Model config saved to: {config_path}")
    
    @classmethod
    def load(cls, model_path: str, config_path: str) -> 'AnomalyAutoencoder':
        """
        Load a trained autoencoder from saved files.
        
        Args:
            model_path: Path to model weights (.weights.h5)
            config_path: Path to configuration (.json)
            
        Returns:
            Loaded AnomalyAutoencoder instance
        """
        # Load configuration
        with open(config_path, 'r') as f:
            config = json.load(f)
        
        # Create instance with saved config
        autoencoder = cls(**config)
        autoencoder.build()
        
        # Load weights
        autoencoder.model.load_weights(model_path)
        print(f"Model loaded from: {model_path}")
        
        return autoencoder


def calculate_threshold(
    errors: np.ndarray,
    method: str = 'zscore',
    k: float = 3.0,
    percentile: float = 95.0
) -> Tuple[float, dict]:
    """
    Calculate anomaly detection threshold from benign validation errors.
    
    Methods (per PDF):
    - 'zscore': threshold = mean + k * std (default k=3)
    - 'percentile': threshold = percentile value (default 95th)
    
    Args:
        errors: Reconstruction errors from BENIGN validation set
        method: Threshold calculation method
        k: Number of standard deviations for zscore method
        percentile: Percentile value for percentile method
        
    Returns:
        Tuple of (threshold_value, stats_dict)
    """
    stats = {
        "mean": float(np.mean(errors)),
        "std": float(np.std(errors)),
        "min": float(np.min(errors)),
        "max": float(np.max(errors)),
        "median": float(np.median(errors)),
        "p90": float(np.percentile(errors, 90)),
        "p95": float(np.percentile(errors, 95)),
        "p99": float(np.percentile(errors, 99))
    }
    
    if method == 'zscore':
        threshold = stats['mean'] + k * stats['std']
        stats['method'] = f'zscore (k={k})'
    elif method == 'percentile':
        threshold = np.percentile(errors, percentile)
        stats['method'] = f'percentile ({percentile}th)'
    else:
        raise ValueError(f"Unknown method: {method}")
    
    stats['threshold'] = float(threshold)
    
    print(f"\nThreshold Calculation ({stats['method']}):")
    print(f"  Mean error: {stats['mean']:.6f}")
    print(f"  Std error: {stats['std']:.6f}")
    print(f"  Threshold: {threshold:.6f}")
    
    return threshold, stats


if __name__ == "__main__":
    # Quick test of the architecture
    print("Testing Autoencoder Architecture...")
    
    autoencoder = AnomalyAutoencoder(input_dim=10)
    model = autoencoder.build()
    
    # Test with random data
    X_test = np.random.randn(10, 10)
    errors = autoencoder.get_reconstruction_error(X_test)
    print(f"\nTest reconstruction errors: {errors}")
    
    print("\nAutoencoder architecture test passed!")
