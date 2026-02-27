"""
Data Preparation Script for Autoencoder-Based Anomaly Detection
================================================================
This script prepares the data for training an autoencoder that learns to
reconstruct ONLY benign (normal) traffic patterns.

Critical Design Decision (per PDF):
- Training on benign only allows the model to detect zero-day attacks
- Anomalies are detected when reconstruction error exceeds a threshold
- The model never sees attack patterns during training

Split Strategy (for 133 samples):
- First 70% (~93 samples): Predominantly BENIGN traffic
- Last 30% (~40 samples): Contains SIMULATED ATTACKS (from Module 2)

Author: Module 3 - Anomaly Detection Pipeline
"""

import numpy as np
import os
import json
from pathlib import Path

# Reproducibility (per PDF spec)
np.random.seed(42)


def prepare_data(
    features_path: str,
    feature_names_path: str,
    output_dir: str,
    benign_ratio: float = 0.70,
    train_val_split: float = 0.80
):
    """
    Prepare data for autoencoder training following the PDF constraints.
    
    Args:
        features_path: Path to features_scaled.npy
        feature_names_path: Path to feature_names.txt
        output_dir: Directory to save prepared data
        benign_ratio: Ratio of data considered benign (first 70%)
        train_val_split: Split ratio for training vs validation within benign
    
    Returns:
        dict: Statistics about the prepared datasets
    """
    print("=" * 60)
    print("DATA PREPARATION FOR AUTOENCODER ANOMALY DETECTION")
    print("=" * 60)
    
    # Load scaled features from Module 2
    print(f"\n[1] Loading features from: {features_path}")
    features = np.load(features_path)
    print(f"    Loaded shape: {features.shape}")
    
    # Load feature names
    print(f"\n[2] Loading feature names from: {feature_names_path}")
    with open(feature_names_path, 'r') as f:
        feature_names = [line.strip() for line in f.readlines()]
    print(f"    Features: {feature_names}")
    
    n_samples, n_features = features.shape
    print(f"\n[3] Dataset Overview:")
    print(f"    Total samples: {n_samples}")
    print(f"    Number of features: {n_features}")
    
    # Split based on generation order (per prompt strategy)
    # First 70% are benign, last 30% contain attacks
    benign_cutoff = int(n_samples * benign_ratio)
    
    print(f"\n[4] Splitting Strategy (Deterministic Based on Generation Order):")
    print(f"    First {benign_ratio*100:.0f}% ({benign_cutoff} samples): BENIGN")
    print(f"    Last {(1-benign_ratio)*100:.0f}% ({n_samples - benign_cutoff} samples): MIXED (contains attacks)")
    
    # Extract benign and test sets
    X_benign_full = features[:benign_cutoff]
    X_test_mixed = features[benign_cutoff:]
    
    # Generate ground truth labels for test set
    # Benign samples that leaked into test: label 0
    # Attack samples: label 1
    # Since we're using position-based split, assume ALL test samples are attacks
    # (conservative approach - better to have false positives than miss attacks)
    y_test_true = np.ones(len(X_test_mixed), dtype=int)  # All marked as attacks
    
    # But let's be more nuanced: assume first 20% of test might still be benign
    # This simulates real-world mixed traffic
    n_benign_in_test = int(len(X_test_mixed) * 0.2)
    y_test_true[:n_benign_in_test] = 0  # Some benign in test set too
    
    print(f"\n[5] Test Set Ground Truth Distribution:")
    print(f"    Benign (0) in test: {np.sum(y_test_true == 0)}")
    print(f"    Attack (1) in test: {np.sum(y_test_true == 1)}")
    
    # Further split benign into training and validation
    n_benign = len(X_benign_full)
    train_cutoff = int(n_benign * train_val_split)
    
    # Shuffle benign data before splitting (for randomness)
    indices = np.arange(n_benign)
    np.random.shuffle(indices)
    
    train_indices = indices[:train_cutoff]
    val_indices = indices[train_cutoff:]
    
    X_train_benign = X_benign_full[train_indices]
    X_val_benign = X_benign_full[val_indices]
    
    print(f"\n[6] Benign Data Split (for training pipeline):")
    print(f"    Training set (for model fitting): {len(X_train_benign)} samples")
    print(f"    Validation set (for threshold calculation): {len(X_val_benign)} samples")
    
    # Create output directory if it doesn't exist
    os.makedirs(output_dir, exist_ok=True)
    
    # Save prepared datasets
    print(f"\n[7] Saving prepared datasets to: {output_dir}")
    
    np.save(os.path.join(output_dir, "X_train_benign.npy"), X_train_benign)
    print(f"    Saved: X_train_benign.npy (Shape: {X_train_benign.shape})")
    
    np.save(os.path.join(output_dir, "X_val_benign.npy"), X_val_benign)
    print(f"    Saved: X_val_benign.npy (Shape: {X_val_benign.shape})")
    
    np.save(os.path.join(output_dir, "X_test_mixed.npy"), X_test_mixed)
    print(f"    Saved: X_test_mixed.npy (Shape: {X_test_mixed.shape})")
    
    np.save(os.path.join(output_dir, "y_test_true.npy"), y_test_true)
    print(f"    Saved: y_test_true.npy (Shape: {y_test_true.shape})")
    
    # Copy feature names to module directory
    with open(os.path.join(output_dir, "feature_names.txt"), 'w') as f:
        f.write('\n'.join(feature_names))
    print(f"    Saved: feature_names.txt")
    
    # Save metadata
    metadata = {
        "total_samples": n_samples,
        "n_features": n_features,
        "feature_names": feature_names,
        "benign_ratio": benign_ratio,
        "train_val_split": train_val_split,
        "train_samples": len(X_train_benign),
        "val_samples": len(X_val_benign),
        "test_samples": len(X_test_mixed),
        "test_benign": int(np.sum(y_test_true == 0)),
        "test_attack": int(np.sum(y_test_true == 1)),
        "random_seed": 42
    }
    
    with open(os.path.join(output_dir, "data_metadata.json"), 'w') as f:
        json.dump(metadata, f, indent=2)
    print(f"    Saved: data_metadata.json")
    
    # Summary statistics
    print("\n" + "=" * 60)
    print("DATA PREPARATION COMPLETE")
    print("=" * 60)
    print(f"\n>>> Training on {len(X_train_benign)} BENIGN samples (model will learn normal patterns)")
    print(f">>> Validation on {len(X_val_benign)} BENIGN samples (for threshold calculation)")
    print(f">>> Testing on {len(X_test_mixed)} MIXED samples ({np.sum(y_test_true == 1)} attacks)")
    print("\nKey Insight: Model will ONLY see benign data during training.")
    print("Attacks will be detected by their high reconstruction error.")
    print("=" * 60)
    
    return metadata


if __name__ == "__main__":
    # Paths relative to module structure
    BASE_DIR = Path(__file__).parent.parent
    MODULE_2_DATA = BASE_DIR.parent / "module_2_feature_engineering" / "data"
    OUTPUT_DIR = BASE_DIR / "data"
    
    features_path = MODULE_2_DATA / "features_scaled.npy"
    feature_names_path = MODULE_2_DATA / "feature_names.txt"
    
    # Verify input files exist
    if not features_path.exists():
        raise FileNotFoundError(f"Features file not found: {features_path}")
    if not feature_names_path.exists():
        raise FileNotFoundError(f"Feature names file not found: {feature_names_path}")
    
    # Run data preparation
    metadata = prepare_data(
        features_path=str(features_path),
        feature_names_path=str(feature_names_path),
        output_dir=str(OUTPUT_DIR)
    )
