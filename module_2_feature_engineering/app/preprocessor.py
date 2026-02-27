"""
Data Preprocessor for Module 2 Feature Engineering.

This module prepares the raw feature data for the Autoencoder model by:
1. Loading raw Parquet features
2. Cleaning and validating data
3. Imputing missing values
4. Scaling features (StandardScaler - Zero mean, Unit variance)
5. Saving the scaled data as NumPy array for model training

Why StandardScaler for Autoencoders:
- Autoencoders are sensitive to feature scales
- Features with larger ranges dominate reconstruction loss
- Zero mean, unit variance ensures all features contribute equally
- Essential for gradient-based optimization convergence

Reference: Deep Learning Best Practices for Tabular Data
"""

import argparse
import logging
import os
import pickle
import sys
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import numpy as np
import pandas as pd
from sklearn.preprocessing import StandardScaler

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[logging.StreamHandler(sys.stdout)]
)
logger = logging.getLogger("preprocessor")


# Numerical feature columns for scaling
# These are the features that will be fed to the Autoencoder
NUMERICAL_FEATURES = [
    'conn_rate',           # Connection rate (connections/sec)
    'byte_rate',           # Byte transfer rate (bytes/sec)
    'port_entropy',        # Port diversity (log2 scale)
    'error_ratio',         # Error/denial ratio (0-1)
    'avg_packet_size',     # Average packet size (bytes)
    'flow_duration_variance',  # Flow timing variance
    'unique_dest_count',   # Unique destination IPs
    'severity_mean',       # Average severity level
    'event_count',         # Events in window
    'window_duration_sec'  # Window duration
]

# Columns to exclude from scaling (identifiers, timestamps)
NON_NUMERICAL_COLUMNS = ['source_ip', 'timestamp']


class DataPreprocessor:
    """
    Preprocessor for converting raw features to scaled numerical matrix.
    
    Implements a complete preprocessing pipeline:
    1. Data validation and cleaning
    2. Missing value imputation
    3. Outlier handling (optional)
    4. StandardScaler normalization
    """
    
    def __init__(
        self,
        data_dir: str = "./data",
        nan_threshold: float = 0.5,
        imputation_strategy: str = "median"
    ):
        """
        Initialize the preprocessor.
        
        Args:
            data_dir: Directory containing raw features
            nan_threshold: Remove rows with more than this fraction of NaNs
            imputation_strategy: 'median' or 'mean' for remaining NaNs
        """
        self.data_dir = Path(data_dir)
        self.nan_threshold = nan_threshold
        self.imputation_strategy = imputation_strategy
        self.scaler: Optional[StandardScaler] = None
        self.feature_names: List[str] = []
        self.stats: Dict = {}
    
    def load_data(self, filename: str = "features_raw.parquet") -> pd.DataFrame:
        """
        Load raw features from Parquet file.
        
        Args:
            filename: Name of the Parquet file
            
        Returns:
            DataFrame with raw features
        """
        filepath = self.data_dir / filename
        
        if not filepath.exists():
            raise FileNotFoundError(f"Feature file not found: {filepath}")
        
        df = pd.read_parquet(filepath)
        logger.info(f"Loaded {len(df)} rows from {filepath}")
        
        self.stats['initial_rows'] = len(df)
        self.stats['initial_columns'] = len(df.columns)
        
        return df
    
    def validate_and_clean(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        Validate and clean the dataset.
        
        Steps:
        1. Check for required columns
        2. Remove duplicate rows
        3. Remove rows with excessive NaNs
        4. Handle infinite values
        
        Args:
            df: Input DataFrame
            
        Returns:
            Cleaned DataFrame
        """
        logger.info("Validating and cleaning data...")
        
        # Check required columns
        available_features = [f for f in NUMERICAL_FEATURES if f in df.columns]
        missing_features = [f for f in NUMERICAL_FEATURES if f not in df.columns]
        
        if missing_features:
            logger.warning(f"Missing features: {missing_features}")
        
        if not available_features:
            raise ValueError("No numerical features found in data!")
        
        self.feature_names = available_features
        logger.info(f"Using features: {self.feature_names}")
        
        # Remove exact duplicates
        initial_len = len(df)
        df = df.drop_duplicates()
        duplicates_removed = initial_len - len(df)
        if duplicates_removed > 0:
            logger.info(f"Removed {duplicates_removed} duplicate rows")
        
        # Calculate NaN ratio per row
        nan_ratio = df[self.feature_names].isna().sum(axis=1) / len(self.feature_names)
        
        # Remove rows with too many NaNs
        initial_len = len(df)
        df = df[nan_ratio <= self.nan_threshold]
        nan_rows_removed = initial_len - len(df)
        if nan_rows_removed > 0:
            logger.info(f"Removed {nan_rows_removed} rows with >{self.nan_threshold*100:.0f}% NaNs")
        
        # Replace infinite values with NaN (will be imputed)
        for col in self.feature_names:
            if col in df.columns:
                inf_count = np.isinf(df[col]).sum()
                if inf_count > 0:
                    df[col] = df[col].replace([np.inf, -np.inf], np.nan)
                    logger.info(f"Replaced {inf_count} infinite values in '{col}'")
        
        self.stats['rows_after_cleaning'] = len(df)
        self.stats['duplicates_removed'] = duplicates_removed
        self.stats['nan_rows_removed'] = nan_rows_removed
        
        return df
    
    def impute_missing(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        Impute remaining missing values.
        
        Uses median imputation by default as it's robust to outliers,
        which is important for cybersecurity data where attacks create outliers.
        
        Args:
            df: Input DataFrame
            
        Returns:
            DataFrame with imputed values
        """
        logger.info(f"Imputing missing values using {self.imputation_strategy}...")
        
        imputation_counts = {}
        
        for col in self.feature_names:
            if col not in df.columns:
                continue
                
            nan_count = df[col].isna().sum()
            if nan_count > 0:
                if self.imputation_strategy == "median":
                    fill_value = df[col].median()
                else:
                    fill_value = df[col].mean()
                
                df[col] = df[col].fillna(fill_value)
                imputation_counts[col] = nan_count
                logger.debug(f"Imputed {nan_count} values in '{col}' with {fill_value:.4f}")
        
        if imputation_counts:
            logger.info(f"Imputed values in {len(imputation_counts)} columns: {imputation_counts}")
        
        self.stats['imputation_counts'] = imputation_counts
        
        return df
    
    def scale_features(
        self,
        df: pd.DataFrame,
        fit: bool = True
    ) -> Tuple[np.ndarray, StandardScaler]:
        """
        Apply StandardScaler to numerical features.
        
        StandardScaler formula: z = (x - μ) / σ
        - μ: Mean of the feature
        - σ: Standard deviation of the feature
        
        This transformation is CRITICAL for Autoencoders because:
        1. Features with different scales get equal weight in loss
        2. Gradient descent converges faster
        3. Latent space representations are more meaningful
        
        Args:
            df: Input DataFrame with imputed values
            fit: If True, fit new scaler; if False, use existing
            
        Returns:
            Tuple of (scaled numpy array, fitted scaler)
        """
        logger.info("Scaling features using StandardScaler...")
        
        # Extract numerical features
        X = df[self.feature_names].values
        
        if fit:
            self.scaler = StandardScaler()
            X_scaled = self.scaler.fit_transform(X)
            
            # Log scaling parameters
            logger.info("Scaling parameters (mean, std):")
            for i, feature in enumerate(self.feature_names):
                logger.info(f"  {feature}: mean={self.scaler.mean_[i]:.4f}, "
                          f"std={self.scaler.scale_[i]:.4f}")
        else:
            if self.scaler is None:
                raise ValueError("No scaler fitted. Call with fit=True first or load a saved scaler.")
            X_scaled = self.scaler.transform(X)
        
        self.stats['final_shape'] = X_scaled.shape
        self.stats['feature_names'] = self.feature_names
        
        return X_scaled, self.scaler
    
    def save_outputs(
        self,
        X_scaled: np.ndarray,
        scaler: StandardScaler,
        df: pd.DataFrame,
        output_prefix: str = "features"
    ) -> Dict[str, Path]:
        """
        Save processed outputs.
        
        Saves:
        1. Scaled features as NumPy array (.npy)
        2. Fitted scaler as pickle (.pkl)
        3. Metadata CSV with source IPs and timestamps
        4. Processing statistics as JSON
        
        Args:
            X_scaled: Scaled feature matrix
            scaler: Fitted StandardScaler
            df: Original DataFrame with identifiers
            output_prefix: Prefix for output files
            
        Returns:
            Dictionary of output file paths
        """
        output_paths = {}
        
        # 1. Save scaled features as NumPy array
        features_path = self.data_dir / f"{output_prefix}_scaled.npy"
        np.save(features_path, X_scaled)
        output_paths['features'] = features_path
        logger.info(f"Saved scaled features to {features_path}")
        
        # 2. Save scaler for inference
        scaler_path = self.data_dir / "scaler.pkl"
        with open(scaler_path, 'wb') as f:
            pickle.dump(scaler, f)
        output_paths['scaler'] = scaler_path
        logger.info(f"Saved scaler to {scaler_path}")
        
        # 3. Save metadata (for linking predictions back to IPs)
        if 'source_ip' in df.columns:
            metadata_df = df[['source_ip', 'timestamp']].copy() if 'timestamp' in df.columns else df[['source_ip']].copy()
            metadata_path = self.data_dir / f"{output_prefix}_metadata.csv"
            metadata_df.to_csv(metadata_path, index=False)
            output_paths['metadata'] = metadata_path
            logger.info(f"Saved metadata to {metadata_path}")
        
        # 4. Save feature names for reference
        feature_names_path = self.data_dir / "feature_names.txt"
        with open(feature_names_path, 'w') as f:
            f.write('\n'.join(self.feature_names))
        output_paths['feature_names'] = feature_names_path
        
        return output_paths
    
    def print_summary(self) -> None:
        """Print a summary of the preprocessing results."""
        print("\n" + "="*60)
        print("PREPROCESSING SUMMARY")
        print("="*60)
        print(f"Initial rows:           {self.stats.get('initial_rows', 'N/A')}")
        print(f"Rows after cleaning:    {self.stats.get('rows_after_cleaning', 'N/A')}")
        print(f"Duplicates removed:     {self.stats.get('duplicates_removed', 'N/A')}")
        print(f"NaN rows removed:       {self.stats.get('nan_rows_removed', 'N/A')}")
        print(f"\nFinal shape:           {self.stats.get('final_shape', 'N/A')}")
        print(f"Feature count:          {len(self.feature_names)}")
        print(f"\nFeatures:")
        for i, name in enumerate(self.feature_names, 1):
            print(f"  {i}. {name}")
        print("="*60)
    
    def process(
        self,
        input_file: str = "features_raw.parquet",
        output_prefix: str = "features"
    ) -> Tuple[np.ndarray, StandardScaler]:
        """
        Run the complete preprocessing pipeline.
        
        Args:
            input_file: Input Parquet file name
            output_prefix: Prefix for output files
            
        Returns:
            Tuple of (scaled features array, fitted scaler)
        """
        # 1. Load data
        df = self.load_data(input_file)
        
        # 2. Validate and clean
        df = self.validate_and_clean(df)
        
        # 3. Impute missing values
        df = self.impute_missing(df)
        
        # 4. Scale features
        X_scaled, scaler = self.scale_features(df, fit=True)
        
        # 5. Save outputs
        self.save_outputs(X_scaled, scaler, df, output_prefix)
        
        # 6. Print summary
        self.print_summary()
        
        return X_scaled, scaler


def load_scaler(scaler_path: str) -> StandardScaler:
    """Load a saved scaler for inference."""
    with open(scaler_path, 'rb') as f:
        return pickle.load(f)


def transform_for_inference(
    features_df: pd.DataFrame,
    scaler: StandardScaler,
    feature_names: List[str]
) -> np.ndarray:
    """
    Transform new features for inference using a pre-fitted scaler.
    
    Args:
        features_df: DataFrame with raw features
        scaler: Pre-fitted StandardScaler
        feature_names: List of feature column names
        
    Returns:
        Scaled numpy array ready for model inference
    """
    X = features_df[feature_names].values
    return scaler.transform(X)


def main():
    """Main entry point for preprocessing."""
    parser = argparse.ArgumentParser(description="Preprocess raw features for Autoencoder")
    parser.add_argument("--data-dir", default="./data",
                       help="Directory containing raw features")
    parser.add_argument("--input-file", default="features_raw.parquet",
                       help="Input Parquet file name")
    parser.add_argument("--output-prefix", default="features",
                       help="Prefix for output files")
    parser.add_argument("--nan-threshold", type=float, default=0.5,
                       help="Remove rows with more than this fraction of NaNs")
    parser.add_argument("--imputation", choices=["median", "mean"], default="median",
                       help="Imputation strategy for missing values")
    args = parser.parse_args()
    
    # Create preprocessor
    preprocessor = DataPreprocessor(
        data_dir=args.data_dir,
        nan_threshold=args.nan_threshold,
        imputation_strategy=args.imputation
    )
    
    try:
        # Run preprocessing pipeline
        X_scaled, scaler = preprocessor.process(
            input_file=args.input_file,
            output_prefix=args.output_prefix
        )
        
        # Final verification
        print(f"\n✓ Scaled data shape: {X_scaled.shape}")
        print(f"✓ Data range: [{X_scaled.min():.4f}, {X_scaled.max():.4f}]")
        print(f"✓ Data mean: {X_scaled.mean():.6f} (should be ~0)")
        print(f"✓ Data std: {X_scaled.std():.6f} (should be ~1)")
        print("\n✓ Module 2 preprocessing complete. Data is ready for Autoencoder (Module 3).")
        
    except FileNotFoundError as e:
        logger.error(f"Error: {e}")
        logger.error("Run the stream_processor first to generate features.")
        sys.exit(1)
    except Exception as e:
        logger.error(f"Preprocessing failed: {e}", exc_info=True)
        sys.exit(1)


if __name__ == "__main__":
    main()
