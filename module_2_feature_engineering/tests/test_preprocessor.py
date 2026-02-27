"""
Unit tests for the Preprocessor module.
"""

import pytest
import numpy as np
import pandas as pd
import tempfile
import os
from pathlib import Path

# Add parent directory to path for imports
import sys
sys.path.insert(0, str(Path(__file__).parent.parent))

from app.preprocessor import DataPreprocessor, NUMERICAL_FEATURES


class TestDataPreprocessor:
    """Tests for the DataPreprocessor class."""
    
    @pytest.fixture
    def sample_data(self):
        """Create sample feature data."""
        return pd.DataFrame({
            'source_ip': ['192.168.1.100', '192.168.1.101', '192.168.1.102', 
                         '192.168.1.103', '192.168.1.104'],
            'timestamp': ['2024-01-15T10:30:00Z'] * 5,
            'conn_rate': [5.0, 10.0, 2.5, 8.0, 15.0],
            'byte_rate': [1000.0, 5000.0, 500.0, 2000.0, 10000.0],
            'port_entropy': [1.5, 3.0, 1.0, 2.5, 6.0],
            'error_ratio': [0.1, 0.05, 0.2, 0.0, 0.9],
            'avg_packet_size': [500.0, 1000.0, 200.0, 750.0, 2000.0],
            'flow_duration_variance': [0.01, 0.05, 0.02, 0.03, 0.001],
            'unique_dest_count': [5, 10, 2, 8, 50],
            'severity_mean': [2.0, 3.0, 1.5, 2.5, 5.0],
            'event_count': [50, 100, 25, 80, 200],
            'window_duration_sec': [60.0, 60.0, 60.0, 60.0, 60.0]
        })
    
    @pytest.fixture
    def temp_data_dir(self):
        """Create temporary data directory."""
        with tempfile.TemporaryDirectory() as tmpdir:
            yield tmpdir
    
    def test_validate_and_clean_removes_duplicates(self, temp_data_dir, sample_data):
        """Test that duplicate rows are removed."""
        # Add duplicate row
        sample_data = pd.concat([sample_data, sample_data.iloc[[0]]], ignore_index=True)
        
        # Save and load
        parquet_path = Path(temp_data_dir) / "features_raw.parquet"
        sample_data.to_parquet(parquet_path)
        
        preprocessor = DataPreprocessor(data_dir=temp_data_dir)
        df = preprocessor.load_data()
        df_clean = preprocessor.validate_and_clean(df)
        
        assert len(df_clean) == 5  # Original without duplicates
    
    def test_impute_missing_median(self, temp_data_dir, sample_data):
        """Test median imputation for missing values."""
        # Add some NaN values
        sample_data.loc[0, 'conn_rate'] = np.nan
        sample_data.loc[2, 'byte_rate'] = np.nan
        
        # Save and process
        parquet_path = Path(temp_data_dir) / "features_raw.parquet"
        sample_data.to_parquet(parquet_path)
        
        preprocessor = DataPreprocessor(data_dir=temp_data_dir, imputation_strategy="median")
        df = preprocessor.load_data()
        df = preprocessor.validate_and_clean(df)
        df = preprocessor.impute_missing(df)
        
        # Should have no NaNs
        assert df['conn_rate'].isna().sum() == 0
        assert df['byte_rate'].isna().sum() == 0
    
    def test_scale_features_zero_mean_unit_variance(self, temp_data_dir, sample_data):
        """Test that scaling produces zero mean and unit variance."""
        parquet_path = Path(temp_data_dir) / "features_raw.parquet"
        sample_data.to_parquet(parquet_path)
        
        preprocessor = DataPreprocessor(data_dir=temp_data_dir)
        df = preprocessor.load_data()
        df = preprocessor.validate_and_clean(df)
        df = preprocessor.impute_missing(df)
        X_scaled, scaler = preprocessor.scale_features(df)
        
        # Check zero mean
        assert np.abs(X_scaled.mean()) < 1e-10
        
        # Check unit variance (approximately)
        assert np.abs(X_scaled.std() - 1.0) < 0.1
    
    def test_save_outputs(self, temp_data_dir, sample_data):
        """Test that output files are created correctly."""
        parquet_path = Path(temp_data_dir) / "features_raw.parquet"
        sample_data.to_parquet(parquet_path)
        
        preprocessor = DataPreprocessor(data_dir=temp_data_dir)
        X_scaled, scaler = preprocessor.process()
        
        # Check files exist
        assert (Path(temp_data_dir) / "features_scaled.npy").exists()
        assert (Path(temp_data_dir) / "scaler.pkl").exists()
        assert (Path(temp_data_dir) / "feature_names.txt").exists()
    
    def test_full_pipeline(self, temp_data_dir, sample_data):
        """Test the complete preprocessing pipeline."""
        parquet_path = Path(temp_data_dir) / "features_raw.parquet"
        sample_data.to_parquet(parquet_path)
        
        preprocessor = DataPreprocessor(data_dir=temp_data_dir)
        X_scaled, scaler = preprocessor.process()
        
        # Check shape
        assert X_scaled.shape[0] == 5  # 5 samples
        assert X_scaled.shape[1] > 0  # Has features
        
        # Check scaler
        assert scaler is not None
        assert hasattr(scaler, 'mean_')
        assert hasattr(scaler, 'scale_')


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
