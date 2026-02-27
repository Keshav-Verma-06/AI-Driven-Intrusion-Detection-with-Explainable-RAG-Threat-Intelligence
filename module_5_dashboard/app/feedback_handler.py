"""
Feedback Handler for Human-in-the-Loop SOC Dashboard

This module manages:
- Saving analyst feedback (True Positive / False Positive decisions)
- Tracking feedback statistics
- Triggering retraining recommendations
"""

import csv
import os
from datetime import datetime
from pathlib import Path
from typing import Dict, Any, List, Optional
import pandas as pd

from config import FEEDBACK_FILE, DATA_DIR


# Feedback thresholds for retraining recommendations
FALSE_POSITIVE_THRESHOLD = 10  # Recommend retraining after this many FPs
FEEDBACK_REVIEW_WINDOW_HOURS = 24  # Time window for counting FPs


def ensure_data_directory() -> None:
    """Create data directory if it doesn't exist."""
    DATA_DIR.mkdir(parents=True, exist_ok=True)


def initialize_feedback_file() -> None:
    """Create feedback CSV file with headers if it doesn't exist."""
    ensure_data_directory()
    
    if not FEEDBACK_FILE.exists():
        with open(FEEDBACK_FILE, 'w', newline='') as f:
            writer = csv.writer(f)
            writer.writerow([
                'alert_id',
                'decision', 
                'timestamp',
                'analyst_notes',
                'attack_type',
                'anomaly_score',
                'source_ip',
                'mitre_id'
            ])


def save_feedback(
    alert_id: str,
    decision: str,
    alert_data: Optional[Dict[str, Any]] = None,
    analyst_notes: str = ""
) -> Dict[str, Any]:
    """
    Save analyst feedback for an alert.
    
    Args:
        alert_id: Unique identifier for the alert
        decision: Either "TRUE_POSITIVE" or "FALSE_POSITIVE"
        alert_data: Optional alert details to store with feedback
        analyst_notes: Optional notes from the analyst
        
    Returns:
        Dictionary with save status and any warnings
    """
    initialize_feedback_file()
    
    alert_data = alert_data or {}
    
    feedback_record = {
        'alert_id': alert_id,
        'decision': decision,
        'timestamp': datetime.now().isoformat(),
        'analyst_notes': analyst_notes,
        'attack_type': alert_data.get('attack_type', 'Unknown'),
        'anomaly_score': alert_data.get('score', 0.0),
        'source_ip': alert_data.get('source_ip', 'Unknown'),
        'mitre_id': alert_data.get('mitre_id', 'N/A')
    }
    
    # Append to CSV
    with open(FEEDBACK_FILE, 'a', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=feedback_record.keys())
        writer.writerow(feedback_record)
    
    result = {
        'success': True,
        'message': f"Feedback saved for alert {alert_id}",
        'decision': decision,
        'warning': None
    }
    
    # Check for high false positive rate
    fp_stats = get_false_positive_stats()
    if fp_stats['recent_count'] >= FALSE_POSITIVE_THRESHOLD:
        result['warning'] = (
            f"⚠️ High False Positive rate detected! "
            f"{fp_stats['recent_count']} FPs in the last {FEEDBACK_REVIEW_WINDOW_HOURS} hours. "
            f"Consider reviewing and retuning detection thresholds."
        )
    
    return result


def load_feedback_history() -> pd.DataFrame:
    """
    Load all feedback history from the CSV file.
    
    Returns:
        DataFrame with all feedback records
    """
    initialize_feedback_file()
    
    try:
        df = pd.read_csv(FEEDBACK_FILE)
        if not df.empty:
            df['timestamp'] = pd.to_datetime(df['timestamp'])
        return df
    except Exception as e:
        print(f"Error loading feedback: {e}")
        return pd.DataFrame()


def get_feedback_stats() -> Dict[str, Any]:
    """
    Calculate feedback statistics for dashboard display.
    
    Returns:
        Dictionary with feedback statistics
    """
    df = load_feedback_history()
    
    if df.empty:
        return {
            'total_reviewed': 0,
            'true_positives': 0,
            'false_positives': 0,
            'tp_rate': 0.0,
            'fp_rate': 0.0,
            'pending_review': 0
        }
    
    total = len(df)
    true_positives = len(df[df['decision'] == 'TRUE_POSITIVE'])
    false_positives = len(df[df['decision'] == 'FALSE_POSITIVE'])
    
    return {
        'total_reviewed': total,
        'true_positives': true_positives,
        'false_positives': false_positives,
        'tp_rate': round(true_positives / total * 100, 1) if total > 0 else 0.0,
        'fp_rate': round(false_positives / total * 100, 1) if total > 0 else 0.0,
        'pending_review': 0  # Placeholder - would need alert tracking
    }


def get_false_positive_stats() -> Dict[str, Any]:
    """
    Get false positive statistics for retraining recommendations.
    
    Returns:
        Dictionary with FP statistics
    """
    df = load_feedback_history()
    
    if df.empty:
        return {
            'total_count': 0,
            'recent_count': 0,
            'needs_retraining': False
        }
    
    # Filter for false positives
    fp_df = df[df['decision'] == 'FALSE_POSITIVE']
    
    # Count recent FPs (within review window)
    cutoff_time = datetime.now() - pd.Timedelta(hours=FEEDBACK_REVIEW_WINDOW_HOURS)
    recent_fps = len(fp_df[fp_df['timestamp'] >= cutoff_time])
    
    return {
        'total_count': len(fp_df),
        'recent_count': recent_fps,
        'needs_retraining': recent_fps >= FALSE_POSITIVE_THRESHOLD
    }


def get_feedback_by_attack_type() -> Dict[str, Dict[str, int]]:
    """
    Group feedback statistics by attack type.
    
    Returns:
        Dictionary mapping attack types to their TP/FP counts
    """
    df = load_feedback_history()
    
    if df.empty:
        return {}
    
    result = {}
    for attack_type in df['attack_type'].unique():
        type_df = df[df['attack_type'] == attack_type]
        result[attack_type] = {
            'true_positives': len(type_df[type_df['decision'] == 'TRUE_POSITIVE']),
            'false_positives': len(type_df[type_df['decision'] == 'FALSE_POSITIVE'])
        }
    
    return result


def get_reviewed_alert_ids() -> List[str]:
    """
    Get list of alert IDs that have already been reviewed.
    
    Returns:
        List of reviewed alert IDs
    """
    df = load_feedback_history()
    
    if df.empty:
        return []
    
    return df['alert_id'].tolist()


def check_alert_reviewed(alert_id: str) -> Optional[str]:
    """
    Check if an alert has already been reviewed.
    
    Args:
        alert_id: The alert ID to check
        
    Returns:
        The decision if reviewed, None otherwise
    """
    df = load_feedback_history()
    
    if df.empty:
        return None
    
    matches = df[df['alert_id'] == alert_id]
    if len(matches) > 0:
        return matches.iloc[-1]['decision']
    
    return None


def export_feedback_for_retraining() -> Dict[str, Any]:
    """
    Export feedback data in format suitable for model retraining.
    
    Returns:
        Dictionary with export status and file path
    """
    df = load_feedback_history()
    
    if df.empty:
        return {
            'success': False,
            'message': 'No feedback data available for export'
        }
    
    export_path = DATA_DIR / f"feedback_export_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
    
    # Convert to training-friendly format
    export_data = {
        'export_timestamp': datetime.now().isoformat(),
        'total_samples': len(df),
        'samples': df.to_dict(orient='records')
    }
    
    import json
    with open(export_path, 'w') as f:
        json.dump(export_data, f, indent=2, default=str)
    
    return {
        'success': True,
        'message': f'Exported {len(df)} feedback records',
        'file_path': str(export_path)
    }


def get_retraining_recommendation() -> Dict[str, Any]:
    """
    Generate retraining recommendation based on feedback patterns.
    
    Returns:
        Dictionary with recommendation details
    """
    stats = get_feedback_stats()
    fp_stats = get_false_positive_stats()
    by_type = get_feedback_by_attack_type()
    
    recommendations = []
    severity = "LOW"
    
    # Check overall FP rate
    if stats['fp_rate'] > 30:
        recommendations.append(
            "High overall false positive rate (>30%). Consider lowering anomaly threshold."
        )
        severity = "HIGH"
    elif stats['fp_rate'] > 15:
        recommendations.append(
            "Moderate false positive rate (>15%). Monitor trend before adjusting."
        )
        severity = "MEDIUM"
    
    # Check recent FP surge
    if fp_stats['needs_retraining']:
        recommendations.append(
            f"Recent FP surge: {fp_stats['recent_count']} false positives in last 24 hours."
        )
        severity = "HIGH"
    
    # Check by attack type
    for attack_type, counts in by_type.items():
        total = counts['true_positives'] + counts['false_positives']
        if total >= 5 and counts['false_positives'] / total > 0.5:
            recommendations.append(
                f"'{attack_type}' has >50% FP rate. Review detection rules for this type."
            )
    
    return {
        'needs_attention': len(recommendations) > 0,
        'severity': severity,
        'recommendations': recommendations,
        'stats': stats,
        'fp_stats': fp_stats
    }


if __name__ == "__main__":
    # Test feedback handler
    print("Testing feedback handler...")
    
    # Initialize
    initialize_feedback_file()
    print(f"Feedback file: {FEEDBACK_FILE}")
    
    # Test save
    result = save_feedback(
        alert_id="TEST-0001",
        decision="TRUE_POSITIVE",
        alert_data={
            'attack_type': 'Port Scan',
            'score': 0.85,
            'source_ip': '192.168.1.100',
            'mitre_id': 'T1046'
        },
        analyst_notes="Test feedback"
    )
    print(f"Save result: {result}")
    
    # Test stats
    stats = get_feedback_stats()
    print(f"Feedback stats: {stats}")
