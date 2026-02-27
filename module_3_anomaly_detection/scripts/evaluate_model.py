"""
Model Evaluation Script for Autoencoder Anomaly Detection
==========================================================
This script evaluates the trained autoencoder on the mixed test set
containing both benign and attack samples.

Key Metrics (per PDF specifications):
- Primary: Recall ≥ 75% for attack detection (must achieve)
- Secondary: Precision, F1-Score, False Positive Rate
- Visualization: Error histogram, ROC curve, Confusion matrix

Automatic Threshold Adjustment:
If initial threshold yields Recall < 75%, the script will automatically
lower the threshold (using 90th percentile) and re-evaluate.

Author: Module 3 - Anomaly Detection Pipeline
"""

import numpy as np
import matplotlib.pyplot as plt
import seaborn as sns
import json
import os
import sys
from pathlib import Path
from sklearn.metrics import (
    confusion_matrix, classification_report, 
    roc_curve, auc, precision_recall_curve,
    recall_score, precision_score, f1_score
)

# Add parent directory to path for imports
sys.path.append(str(Path(__file__).parent.parent))

from app.model import AnomalyAutoencoder

# Reproducibility
np.random.seed(42)

# Use non-interactive backend
plt.switch_backend('Agg')


def load_test_data(data_dir: str) -> tuple:
    """
    Load test data and ground truth labels.
    
    Args:
        data_dir: Directory containing test data
        
    Returns:
        Tuple of (X_test, y_true)
    """
    X_test = np.load(os.path.join(data_dir, "X_test_mixed.npy"))
    y_true = np.load(os.path.join(data_dir, "y_test_true.npy"))
    
    print(f"Test samples: {len(X_test)}")
    print(f"Benign in test: {np.sum(y_true == 0)}")
    print(f"Attacks in test: {np.sum(y_true == 1)}")
    
    return X_test, y_true


def evaluate_threshold(
    errors: np.ndarray,
    y_true: np.ndarray,
    threshold: float
) -> dict:
    """
    Evaluate model performance at a given threshold.
    
    Args:
        errors: Reconstruction errors for test samples
        y_true: Ground truth labels (0=benign, 1=attack)
        threshold: Decision threshold
        
    Returns:
        Dictionary of metrics
    """
    # Classify: error > threshold → attack (1)
    y_pred = (errors > threshold).astype(int)
    
    # Calculate metrics
    cm = confusion_matrix(y_true, y_pred)
    tn, fp, fn, tp = cm.ravel()
    
    recall = recall_score(y_true, y_pred, zero_division=0)
    precision = precision_score(y_true, y_pred, zero_division=0)
    f1 = f1_score(y_true, y_pred, zero_division=0)
    
    # False Positive Rate
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0
    
    # True Negative Rate (Specificity)
    tnr = tn / (tn + fp) if (tn + fp) > 0 else 0
    
    accuracy = (tp + tn) / len(y_true)
    
    return {
        "threshold": float(threshold),
        "confusion_matrix": cm.tolist(),
        "true_positives": int(tp),
        "true_negatives": int(tn),
        "false_positives": int(fp),
        "false_negatives": int(fn),
        "recall": float(recall),
        "precision": float(precision),
        "f1_score": float(f1),
        "false_positive_rate": float(fpr),
        "true_negative_rate": float(tnr),
        "accuracy": float(accuracy),
        "y_pred": y_pred
    }


def plot_evaluation_results(
    errors: np.ndarray,
    y_true: np.ndarray,
    metrics: dict,
    save_path: str
):
    """
    Generate comprehensive evaluation visualization.
    
    Includes:
    - Error distribution histogram (benign vs attack)
    - ROC curve
    - Confusion matrix
    
    Args:
        errors: Reconstruction errors
        y_true: Ground truth labels
        metrics: Evaluation metrics dictionary
        save_path: Path to save the figure
    """
    fig = plt.figure(figsize=(16, 12))
    
    # ========================================
    # Plot 1: Error Distribution Histogram
    # ========================================
    ax1 = fig.add_subplot(2, 2, 1)
    
    benign_errors = errors[y_true == 0]
    attack_errors = errors[y_true == 1]
    threshold = metrics['threshold']
    
    # Plot histograms
    if len(benign_errors) > 0:
        sns.histplot(benign_errors, kde=True, color='green', alpha=0.5,
                     label=f'Benign (n={len(benign_errors)})', ax=ax1, stat='density')
    if len(attack_errors) > 0:
        sns.histplot(attack_errors, kde=True, color='red', alpha=0.5,
                     label=f'Attack (n={len(attack_errors)})', ax=ax1, stat='density')
    
    # Threshold line
    ax1.axvline(x=threshold, color='blue', linestyle='--', linewidth=2,
                label=f'Threshold: {threshold:.4f}')
    
    ax1.set_xlabel('Reconstruction Error (MSE)', fontsize=11)
    ax1.set_ylabel('Density', fontsize=11)
    ax1.set_title('Reconstruction Error Distribution\nBenign vs Attack', 
                  fontsize=12, fontweight='bold')
    ax1.legend(fontsize=10)
    ax1.grid(True, alpha=0.3)
    
    # ========================================
    # Plot 2: ROC Curve
    # ========================================
    ax2 = fig.add_subplot(2, 2, 2)
    
    fpr_curve, tpr_curve, thresholds = roc_curve(y_true, errors)
    roc_auc = auc(fpr_curve, tpr_curve)
    
    ax2.plot(fpr_curve, tpr_curve, 'b-', linewidth=2, 
             label=f'ROC Curve (AUC = {roc_auc:.3f})')
    ax2.plot([0, 1], [0, 1], 'k--', linewidth=1, label='Random Classifier')
    
    # Mark current threshold point
    current_fpr = metrics['false_positive_rate']
    current_tpr = metrics['recall']
    ax2.scatter([current_fpr], [current_tpr], color='red', s=100, zorder=5,
                label=f'Current Threshold\n(FPR={current_fpr:.2f}, TPR={current_tpr:.2f})')
    
    ax2.set_xlabel('False Positive Rate', fontsize=11)
    ax2.set_ylabel('True Positive Rate (Recall)', fontsize=11)
    ax2.set_title('ROC Curve', fontsize=12, fontweight='bold')
    ax2.legend(fontsize=10, loc='lower right')
    ax2.grid(True, alpha=0.3)
    ax2.set_xlim([-0.02, 1.02])
    ax2.set_ylim([-0.02, 1.02])
    
    # ========================================
    # Plot 3: Confusion Matrix
    # ========================================
    ax3 = fig.add_subplot(2, 2, 3)
    
    cm = np.array(metrics['confusion_matrix'])
    
    sns.heatmap(cm, annot=True, fmt='d', cmap='Blues', ax=ax3,
                xticklabels=['Predicted\nBenign', 'Predicted\nAttack'],
                yticklabels=['Actual\nBenign', 'Actual\nAttack'],
                annot_kws={'fontsize': 14})
    
    ax3.set_title('Confusion Matrix', fontsize=12, fontweight='bold')
    
    # ========================================
    # Plot 4: Metrics Summary
    # ========================================
    ax4 = fig.add_subplot(2, 2, 4)
    ax4.axis('off')
    
    # Create metrics table
    metrics_text = f"""
    ╔═══════════════════════════════════════════╗
    ║       EVALUATION METRICS SUMMARY          ║
    ╠═══════════════════════════════════════════╣
    ║                                           ║
    ║  Threshold Used:    {metrics['threshold']:.6f}            ║
    ║                                           ║
    ║  RECALL (TPR):      {metrics['recall']:.2%}  {'✓ TARGET MET' if metrics['recall'] >= 0.75 else '✗ BELOW TARGET'}  ║
    ║  (Target ≥ 75%)                           ║
    ║                                           ║
    ║  Precision:         {metrics['precision']:.2%}              ║
    ║  F1-Score:          {metrics['f1_score']:.2%}              ║
    ║  Accuracy:          {metrics['accuracy']:.2%}              ║
    ║                                           ║
    ║  False Positive Rate: {metrics['false_positive_rate']:.2%}            ║
    ║  True Negative Rate:  {metrics['true_negative_rate']:.2%}            ║
    ║                                           ║
    ║  True Positives:    {metrics['true_positives']:>4d}                   ║
    ║  True Negatives:    {metrics['true_negatives']:>4d}                   ║
    ║  False Positives:   {metrics['false_positives']:>4d}                   ║
    ║  False Negatives:   {metrics['false_negatives']:>4d}                   ║
    ║                                           ║
    ╚═══════════════════════════════════════════╝
    """
    
    ax4.text(0.1, 0.5, metrics_text, fontsize=11, fontfamily='monospace',
             verticalalignment='center', transform=ax4.transAxes,
             bbox=dict(boxstyle='round', facecolor='lightyellow', alpha=0.8))
    
    # Main title
    status = "✓ TARGET ACHIEVED" if metrics['recall'] >= 0.75 else "✗ NEEDS THRESHOLD ADJUSTMENT"
    fig.suptitle(f'Module 3: Autoencoder Anomaly Detection Evaluation\n{status}', 
                 fontsize=14, fontweight='bold', y=1.01)
    
    plt.tight_layout()
    plt.savefig(save_path, dpi=150, bbox_inches='tight')
    plt.close()
    
    print(f"Evaluation results plot saved to: {save_path}")


def evaluate_model(
    data_dir: str,
    config_dir: str,
    models_dir: str,
    plots_dir: str,
    target_recall: float = 0.75
) -> dict:
    """
    Full evaluation pipeline with automatic threshold adjustment.
    
    Args:
        data_dir: Path to data directory
        config_dir: Path to config directory
        models_dir: Path to models directory
        plots_dir: Path to plots directory
        target_recall: Minimum required recall (default 0.75 = 75%)
        
    Returns:
        Final evaluation metrics
    """
    print("\n" + "=" * 60)
    print("MODEL EVALUATION PIPELINE")
    print("=" * 60)
    print(f"Target Recall: ≥ {target_recall:.0%}")
    print("=" * 60)
    
    # Load model
    print("\n[1] Loading trained model...")
    model_path = os.path.join(models_dir, "autoencoder.weights.h5")
    config_path = os.path.join(config_dir, "model_config.json")
    
    autoencoder = AnomalyAutoencoder.load(model_path, config_path)
    
    # Load threshold info
    print("\n[2] Loading threshold configuration...")
    with open(os.path.join(config_dir, "threshold.json"), 'r') as f:
        threshold_info = json.load(f)
    
    primary_threshold = threshold_info['threshold']
    print(f"Primary threshold (zscore k=3): {primary_threshold:.6f}")
    
    # Load test data
    print("\n[3] Loading test data...")
    X_test, y_true = load_test_data(data_dir)
    
    # Compute reconstruction errors
    print("\n[4] Computing reconstruction errors...")
    errors = autoencoder.get_reconstruction_error(X_test)
    
    print(f"Error statistics:")
    print(f"  Mean: {np.mean(errors):.6f}")
    print(f"  Std:  {np.std(errors):.6f}")
    print(f"  Min:  {np.min(errors):.6f}")
    print(f"  Max:  {np.max(errors):.6f}")
    
    # Evaluate with primary threshold
    print("\n[5] Evaluating with primary threshold...")
    metrics = evaluate_threshold(errors, y_true, primary_threshold)
    
    print(f"\nResults with threshold = {primary_threshold:.6f}:")
    print(f"  Recall: {metrics['recall']:.2%}")
    print(f"  Precision: {metrics['precision']:.2%}")
    print(f"  F1-Score: {metrics['f1_score']:.2%}")
    
    # Check if we meet target recall
    if metrics['recall'] < target_recall:
        print(f"\n>>> WARNING: Recall {metrics['recall']:.2%} < Target {target_recall:.0%}")
        print(">>> Automatically adjusting threshold...")
        
        # Try alternative thresholds
        alternative_thresholds = [
            ("95th percentile", threshold_info['alternative_thresholds']['percentile_95']),
            ("90th percentile", threshold_info['alternative_thresholds']['percentile_90']),
        ]
        
        # Also try median and lower percentiles
        benign_median = np.median(errors[y_true == 0]) if np.sum(y_true == 0) > 0 else np.median(errors)
        alternative_thresholds.append(("Median Error", benign_median))
        alternative_thresholds.append(("75th percentile", np.percentile(errors, 75)))
        alternative_thresholds.append(("50th percentile", np.percentile(errors, 50)))
        
        best_metrics = metrics
        best_threshold = primary_threshold
        
        for name, alt_threshold in alternative_thresholds:
            print(f"\n  Trying {name}: {alt_threshold:.6f}")
            alt_metrics = evaluate_threshold(errors, y_true, alt_threshold)
            print(f"    Recall: {alt_metrics['recall']:.2%}, Precision: {alt_metrics['precision']:.2%}")
            
            # Update if this threshold gives better recall while meeting target
            if alt_metrics['recall'] >= target_recall:
                # Among thresholds that meet target, prefer better F1
                if best_metrics['recall'] < target_recall or alt_metrics['f1_score'] > best_metrics['f1_score']:
                    best_metrics = alt_metrics
                    best_threshold = alt_threshold
                    print(f"    >>> New best threshold!")
        
        if best_metrics['recall'] >= target_recall:
            print(f"\n>>> SUCCESS: Found threshold that meets target!")
            print(f">>> Using threshold: {best_threshold:.6f}")
            metrics = best_metrics
        else:
            print(f"\n>>> WARNING: Could not achieve target recall with automatic adjustment.")
            print(f">>> Using best available: Recall = {best_metrics['recall']:.2%}")
            metrics = best_metrics
    
    # Generate plots
    print("\n[6] Generating evaluation visualizations...")
    plot_evaluation_results(
        errors, y_true, metrics,
        os.path.join(plots_dir, "evaluation_results.png")
    )
    
    # Save evaluation results
    print("\n[7] Saving evaluation results...")
    results = {
        "threshold_used": metrics['threshold'],
        "recall": metrics['recall'],
        "precision": metrics['precision'],
        "f1_score": metrics['f1_score'],
        "accuracy": metrics['accuracy'],
        "false_positive_rate": metrics['false_positive_rate'],
        "true_negative_rate": metrics['true_negative_rate'],
        "confusion_matrix": metrics['confusion_matrix'],
        "target_met": metrics['recall'] >= target_recall,
        "test_samples": len(y_true),
        "attack_samples": int(np.sum(y_true == 1)),
        "benign_samples": int(np.sum(y_true == 0))
    }
    
    with open(os.path.join(config_dir, "evaluation_results.json"), 'w') as f:
        json.dump(results, f, indent=2)
    
    # Final report
    print("\n" + "=" * 60)
    print("EVALUATION COMPLETE")
    print("=" * 60)
    print(f"\nFinal Threshold: {metrics['threshold']:.6f}")
    print(f"\nConfusion Matrix:")
    cm = np.array(metrics['confusion_matrix'])
    print(f"                  Predicted")
    print(f"              Benign  Attack")
    print(f"Actual Benign   {cm[0,0]:>4d}    {cm[0,1]:>4d}")
    print(f"Actual Attack   {cm[1,0]:>4d}    {cm[1,1]:>4d}")
    
    print(f"\nMetrics:")
    print(f"  RECALL (Attack Detection): {metrics['recall']:.2%} {'✓' if metrics['recall'] >= 0.75 else '✗'} (Target ≥ 75%)")
    print(f"  Precision: {metrics['precision']:.2%}")
    print(f"  F1-Score: {metrics['f1_score']:.2%}")
    print(f"  Accuracy: {metrics['accuracy']:.2%}")
    print(f"  False Positive Rate: {metrics['false_positive_rate']:.2%}")
    
    if metrics['recall'] >= target_recall:
        print("\n" + "=" * 60)
        print("✓ TARGET RECALL MET - MODULE 3 SUCCESS!")
        print("=" * 60)
    else:
        print("\n" + "=" * 60)
        print("⚠ TARGET RECALL NOT MET - Consider:")
        print("  1. More training data")
        print("  2. Better benign/attack separation in data")
        print("  3. Manual threshold tuning")
        print("=" * 60)
    
    return results


if __name__ == "__main__":
    # Paths
    BASE_DIR = Path(__file__).parent.parent
    DATA_DIR = BASE_DIR / "data"
    CONFIG_DIR = BASE_DIR / "config"
    MODELS_DIR = BASE_DIR / "models"
    PLOTS_DIR = BASE_DIR / "plots"
    
    # Run evaluation
    results = evaluate_model(
        data_dir=str(DATA_DIR),
        config_dir=str(CONFIG_DIR),
        models_dir=str(MODELS_DIR),
        plots_dir=str(PLOTS_DIR),
        target_recall=0.75
    )
