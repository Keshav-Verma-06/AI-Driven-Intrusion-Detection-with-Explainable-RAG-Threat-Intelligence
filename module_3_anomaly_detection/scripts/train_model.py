"""
Training Pipeline for Autoencoder Anomaly Detection
====================================================
This script trains the autoencoder on BENIGN data only and calculates
the anomaly detection threshold from validation errors.

Pipeline Steps:
1. Load prepared data (benign training + validation sets)
2. Build and train autoencoder
3. Plot training history
4. Calculate threshold on benign validation set
5. Save all artifacts (model, threshold, config)

Author: Module 3 - Anomaly Detection Pipeline
"""

import numpy as np
import matplotlib.pyplot as plt
import seaborn as sns
import json
import os
import sys
from pathlib import Path

# Add parent directory to path for imports
sys.path.append(str(Path(__file__).parent.parent))

from app.model import AnomalyAutoencoder, calculate_threshold

# Reproducibility
np.random.seed(42)

# Use a non-interactive backend for matplotlib
plt.switch_backend('Agg')


def load_training_data(data_dir: str) -> tuple:
    """
    Load prepared training and validation data.
    
    Args:
        data_dir: Directory containing prepared data
        
    Returns:
        Tuple of (X_train, X_val, feature_names)
    """
    print("\n" + "=" * 60)
    print("LOADING PREPARED DATA")
    print("=" * 60)
    
    X_train = np.load(os.path.join(data_dir, "X_train_benign.npy"))
    X_val = np.load(os.path.join(data_dir, "X_val_benign.npy"))
    
    with open(os.path.join(data_dir, "feature_names.txt"), 'r') as f:
        feature_names = [line.strip() for line in f.readlines()]
    
    print(f"Training samples (BENIGN ONLY): {len(X_train)}")
    print(f"Validation samples (BENIGN ONLY): {len(X_val)}")
    print(f"Features: {len(feature_names)}")
    print("=" * 60)
    
    return X_train, X_val, feature_names


def plot_training_history(history: dict, save_path: str):
    """
    Plot training and validation loss curves.
    
    Args:
        history: Training history dictionary
        save_path: Path to save the plot
    """
    print("\nGenerating training history plot...")
    
    fig, axes = plt.subplots(1, 2, figsize=(14, 5))
    
    # Plot 1: Loss (MSE)
    ax1 = axes[0]
    epochs = range(1, len(history['loss']) + 1)
    ax1.plot(epochs, history['loss'], 'b-', label='Training Loss', linewidth=2)
    ax1.plot(epochs, history['val_loss'], 'r-', label='Validation Loss', linewidth=2)
    ax1.set_xlabel('Epoch', fontsize=12)
    ax1.set_ylabel('MSE Loss', fontsize=12)
    ax1.set_title('Autoencoder Training Progress', fontsize=14, fontweight='bold')
    ax1.legend(fontsize=11)
    ax1.grid(True, alpha=0.3)
    ax1.set_yscale('log')  # Log scale for better visualization
    
    # Add annotations
    final_train_loss = history['loss'][-1]
    final_val_loss = history['val_loss'][-1]
    ax1.annotate(f'Final: {final_train_loss:.4f}', 
                 xy=(len(epochs), final_train_loss),
                 xytext=(len(epochs)-5, final_train_loss*1.5),
                 fontsize=10, color='blue')
    ax1.annotate(f'Final: {final_val_loss:.4f}', 
                 xy=(len(epochs), final_val_loss),
                 xytext=(len(epochs)-5, final_val_loss*0.7),
                 fontsize=10, color='red')
    
    # Plot 2: MAE
    ax2 = axes[1]
    ax2.plot(epochs, history['mae'], 'b-', label='Training MAE', linewidth=2)
    ax2.plot(epochs, history['val_mae'], 'r-', label='Validation MAE', linewidth=2)
    ax2.set_xlabel('Epoch', fontsize=12)
    ax2.set_ylabel('Mean Absolute Error', fontsize=12)
    ax2.set_title('Reconstruction Error (MAE)', fontsize=14, fontweight='bold')
    ax2.legend(fontsize=11)
    ax2.grid(True, alpha=0.3)
    
    # Main title
    fig.suptitle('Module 3: Autoencoder Training on Benign Traffic Only', 
                 fontsize=16, fontweight='bold', y=1.02)
    
    plt.tight_layout()
    plt.savefig(save_path, dpi=150, bbox_inches='tight')
    plt.close()
    
    print(f"Training history plot saved to: {save_path}")


def plot_error_distribution(train_errors: np.ndarray, val_errors: np.ndarray, 
                           threshold: float, save_path: str):
    """
    Plot reconstruction error distribution for benign validation data.
    
    Args:
        train_errors: Errors on training set
        val_errors: Errors on validation set
        threshold: Calculated threshold value
        save_path: Path to save the plot
    """
    print("\nGenerating error distribution plot...")
    
    fig, ax = plt.subplots(figsize=(10, 6))
    
    # Plot distributions
    sns.histplot(train_errors, kde=True, color='blue', alpha=0.5, 
                 label='Training Errors', ax=ax, stat='density')
    sns.histplot(val_errors, kde=True, color='green', alpha=0.5, 
                 label='Validation Errors', ax=ax, stat='density')
    
    # Add threshold line
    ax.axvline(x=threshold, color='red', linestyle='--', linewidth=2, 
               label=f'Threshold: {threshold:.4f}')
    
    ax.set_xlabel('Reconstruction Error (MSE)', fontsize=12)
    ax.set_ylabel('Density', fontsize=12)
    ax.set_title('Benign Data Reconstruction Error Distribution\n(Training Phase)', 
                 fontsize=14, fontweight='bold')
    ax.legend(fontsize=11)
    ax.grid(True, alpha=0.3)
    
    # Add text annotation
    ax.text(threshold * 1.1, ax.get_ylim()[1] * 0.8,
            f'Samples exceeding threshold\nare classified as ANOMALIES',
            fontsize=10, color='red', 
            bbox=dict(boxstyle='round', facecolor='wheat', alpha=0.5))
    
    plt.tight_layout()
    plt.savefig(save_path, dpi=150, bbox_inches='tight')
    plt.close()
    
    print(f"Error distribution plot saved to: {save_path}")


def train_pipeline(
    data_dir: str,
    models_dir: str,
    plots_dir: str,
    config_dir: str,
    epochs: int = 100,
    batch_size: int = 16,
    patience: int = 10,
    threshold_method: str = 'zscore',
    threshold_k: float = 3.0
) -> dict:
    """
    Execute the full training pipeline.
    
    Args:
        data_dir: Path to prepared data
        models_dir: Path to save models
        plots_dir: Path to save plots
        config_dir: Path to save configuration
        epochs: Maximum training epochs
        batch_size: Training batch size
        patience: Early stopping patience
        threshold_method: Method for threshold calculation
        threshold_k: K value for zscore method
        
    Returns:
        Dictionary with training results and metrics
    """
    print("\n" + "=" * 60)
    print("AUTOENCODER TRAINING PIPELINE")
    print("=" * 60)
    print("Training on BENIGN data only to detect zero-day attacks")
    print("=" * 60)
    
    # Ensure directories exist
    os.makedirs(models_dir, exist_ok=True)
    os.makedirs(plots_dir, exist_ok=True)
    os.makedirs(config_dir, exist_ok=True)
    
    # Step 1: Load data
    X_train, X_val, feature_names = load_training_data(data_dir)
    
    # Step 2: Build autoencoder
    print("\n" + "-" * 40)
    print("Building Autoencoder Architecture")
    print("-" * 40)
    
    input_dim = X_train.shape[1]
    autoencoder = AnomalyAutoencoder(
        input_dim=input_dim,
        latent_dim=8,
        l2_reg=0.001,
        dropout_rate=0.2,
        learning_rate=0.001
    )
    autoencoder.build()
    
    # Step 3: Train model
    print("\n" + "-" * 40)
    print("Training (BENIGN data only)")
    print("-" * 40)
    
    history = autoencoder.train(
        X_train, X_val,
        epochs=epochs,
        batch_size=batch_size,
        patience=patience
    )
    
    # Check for NaN losses
    if np.isnan(history['loss'][-1]) or np.isnan(history['val_loss'][-1]):
        raise ValueError("Training produced NaN losses! Check data scaling.")
    
    print("\n>>> Training completed successfully!")
    print(f"    Final training loss: {history['loss'][-1]:.6f}")
    print(f"    Final validation loss: {history['val_loss'][-1]:.6f}")
    
    # Step 4: Plot training history
    plot_training_history(
        history, 
        os.path.join(plots_dir, "training_history.png")
    )
    
    # Step 5: Calculate threshold on validation set
    print("\n" + "-" * 40)
    print("Calculating Anomaly Detection Threshold")
    print("-" * 40)
    
    train_errors = autoencoder.get_reconstruction_error(X_train)
    val_errors = autoencoder.get_reconstruction_error(X_val)
    
    # Use zscore method by default (per PDF)
    threshold, threshold_stats = calculate_threshold(
        val_errors, 
        method=threshold_method, 
        k=threshold_k
    )
    
    # Also calculate percentile-based threshold for comparison
    threshold_p95, stats_p95 = calculate_threshold(
        val_errors, 
        method='percentile', 
        percentile=95
    )
    
    threshold_p90, stats_p90 = calculate_threshold(
        val_errors, 
        method='percentile', 
        percentile=90
    )
    
    # Plot error distribution
    plot_error_distribution(
        train_errors, val_errors, threshold,
        os.path.join(plots_dir, "benign_error_distribution.png")
    )
    
    # Step 6: Save artifacts
    print("\n" + "-" * 40)
    print("Saving Artifacts")
    print("-" * 40)
    
    # Save model (using .weights.h5 extension for Keras 3.x compatibility)
    model_path = os.path.join(models_dir, "autoencoder.weights.h5")
    config_path = os.path.join(config_dir, "model_config.json")
    autoencoder.save(model_path, config_path)
    
    # Save threshold
    threshold_info = {
        "threshold": float(threshold),
        "method": threshold_method,
        "k": threshold_k,
        "stats": threshold_stats,
        "alternative_thresholds": {
            "zscore_k3": float(threshold),
            "percentile_95": float(threshold_p95),
            "percentile_90": float(threshold_p90)
        }
    }
    
    threshold_path = os.path.join(config_dir, "threshold.json")
    with open(threshold_path, 'w') as f:
        json.dump(threshold_info, f, indent=2)
    print(f"Threshold saved to: {threshold_path}")
    
    # Save feature names
    feature_names_path = os.path.join(config_dir, "feature_names.json")
    with open(feature_names_path, 'w') as f:
        json.dump({"features": feature_names}, f, indent=2)
    print(f"Feature names saved to: {feature_names_path}")
    
    # Summary
    print("\n" + "=" * 60)
    print("TRAINING PIPELINE COMPLETE")
    print("=" * 60)
    print(f"Model saved: {model_path}")
    print(f"Threshold (zscore k=3): {threshold:.6f}")
    print(f"Threshold (95th percentile): {threshold_p95:.6f}")
    print(f"Threshold (90th percentile): {threshold_p90:.6f}")
    print("=" * 60)
    
    return {
        "final_train_loss": float(history['loss'][-1]),
        "final_val_loss": float(history['val_loss'][-1]),
        "epochs_trained": len(history['loss']),
        "threshold": float(threshold),
        "threshold_p95": float(threshold_p95),
        "threshold_p90": float(threshold_p90),
        "model_path": model_path,
        "threshold_path": threshold_path
    }


if __name__ == "__main__":
    # Paths
    BASE_DIR = Path(__file__).parent.parent
    DATA_DIR = BASE_DIR / "data"
    MODELS_DIR = BASE_DIR / "models"
    PLOTS_DIR = BASE_DIR / "plots"
    CONFIG_DIR = BASE_DIR / "config"
    
    # Run training pipeline
    results = train_pipeline(
        data_dir=str(DATA_DIR),
        models_dir=str(MODELS_DIR),
        plots_dir=str(PLOTS_DIR),
        config_dir=str(CONFIG_DIR),
        epochs=100,
        batch_size=16,
        patience=10,
        threshold_method='zscore',
        threshold_k=3.0
    )
    
    print("\nTraining Results Summary:")
    for key, value in results.items():
        print(f"  {key}: {value}")
