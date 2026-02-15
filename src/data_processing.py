"""
Data Processing Module for Network Intrusion Detection System
=============================================================
Handles data loading, cleaning, encoding, and preprocessing.

Author: Network Security AI Team
Version: 1.0.0
"""

import pandas as pd
import numpy as np
from sklearn.preprocessing import LabelEncoder, StandardScaler
from typing import Tuple, Dict, Optional
import logging
import os
import joblib

# Configure logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)


class DataProcessor:
    """
    Professional data processing pipeline for network intrusion detection.
    Handles encoding, scaling, and data transformation.
    """
    
    def __init__(self, models_dir: str = "models"):
        self.models_dir = models_dir
        self.label_encoders: Dict[str, LabelEncoder] = {}
        self.scaler: Optional[StandardScaler] = None
        self.categorical_columns = ['protocol_type', 'service', 'flag']
        self.target_column = 'class'
        self.attack_type_column = 'attack_type'
        
        # Attack type mapping for multi-class classification (Stage 2)
        self.attack_mapping = {
            'normal': 'normal',
            'anomaly': 'attack'  # Will be further classified
        }
        
        # DOS attack patterns
        self.dos_patterns = ['back', 'land', 'neptune', 'pod', 'smurf', 'teardrop']
        # Probe attack patterns  
        self.probe_patterns = ['ipsweep', 'nmap', 'portsweep', 'satan']
        # R2L attack patterns
        self.r2l_patterns = ['ftp_write', 'guess_passwd', 'imap', 'multihop', 'phf', 
                            'spy', 'warezclient', 'warezmaster']
        # U2R attack patterns
        self.u2r_patterns = ['buffer_overflow', 'loadmodule', 'perl', 'rootkit']
    
    def load_data(self, filepath: str) -> pd.DataFrame:
        """Load data from CSV file."""
        logger.info(f"Loading data from {filepath}")
        df = pd.read_csv(filepath)
        logger.info(f"Loaded {len(df)} records with {len(df.columns)} features")
        return df
    
    def analyze_class_distribution(self, df: pd.DataFrame) -> Dict:
        """Analyze and log class distribution for imbalance awareness."""
        if self.target_column not in df.columns:
            logger.warning("Target column not found in dataframe")
            return {}
        
        distribution = df[self.target_column].value_counts()
        total = len(df)
        
        logger.info("=" * 50)
        logger.info("CLASS DISTRIBUTION ANALYSIS")
        logger.info("=" * 50)
        
        stats = {}
        for class_name, count in distribution.items():
            percentage = (count / total) * 100
            stats[class_name] = {'count': count, 'percentage': percentage}
            logger.info(f"  {class_name}: {count:,} ({percentage:.2f}%)")
        
        # Calculate imbalance ratio
        if len(distribution) == 2:
            majority = distribution.max()
            minority = distribution.min()
            imbalance_ratio = majority / minority
            stats['imbalance_ratio'] = imbalance_ratio
            logger.info(f"  Imbalance Ratio: {imbalance_ratio:.2f}:1")
        
        logger.info("=" * 50)
        return stats
    
    def create_binary_target(self, df: pd.DataFrame) -> pd.DataFrame:
        """Create binary target for Stage 1 classification."""
        df = df.copy()
        if self.target_column in df.columns:
            df['is_attack'] = (df[self.target_column] != 'normal').astype(int)
            logger.info("Created binary target: is_attack")
        return df
    
    def encode_categorical(self, df: pd.DataFrame, fit: bool = True) -> pd.DataFrame:
        """
        Encode categorical variables using Label Encoding.
        
        Args:
            df: Input dataframe
            fit: Whether to fit the encoders (True for training, False for inference)
        
        Returns:
            Dataframe with encoded categorical columns
        """
        df = df.copy()
        
        for col in self.categorical_columns:
            if col in df.columns:
                if fit:
                    # Fit new encoder
                    le = LabelEncoder()
                    df[col] = le.fit_transform(df[col].astype(str))
                    self.label_encoders[col] = le
                    logger.info(f"Fitted encoder for {col}: {len(le.classes_)} unique values")
                else:
                    # Use existing encoder
                    if col in self.label_encoders:
                        le = self.label_encoders[col]
                        # Handle unseen categories
                        df[col] = df[col].astype(str)
                        unknown_mask = ~df[col].isin(le.classes_)
                        if unknown_mask.any():
                            logger.warning(f"Found {unknown_mask.sum()} unknown values in {col}")
                            # Assign to most frequent class
                            df.loc[unknown_mask, col] = le.classes_[0]
                        df[col] = le.transform(df[col])
        
        return df
    
    def get_feature_columns(self, df: pd.DataFrame) -> list:
        """Get list of feature columns (excluding target and metadata)."""
        exclude_cols = [self.target_column, 'is_attack', 'attack_type', 'id']
        return [col for col in df.columns if col not in exclude_cols]
    
    def scale_features(self, df: pd.DataFrame, feature_cols: list, fit: bool = True) -> pd.DataFrame:
        """
        Scale numerical features using StandardScaler.
        
        Args:
            df: Input dataframe
            feature_cols: List of feature columns to scale
            fit: Whether to fit the scaler (True for training, False for inference)
        
        Returns:
            Dataframe with scaled features
        """
        df = df.copy()
        
        if fit:
            self.scaler = StandardScaler()
            df[feature_cols] = self.scaler.fit_transform(df[feature_cols])
            logger.info(f"Fitted scaler on {len(feature_cols)} features")
        else:
            if self.scaler is not None:
                df[feature_cols] = self.scaler.transform(df[feature_cols])
        
        return df
    
    def prepare_train_data(self, df: pd.DataFrame) -> Tuple[pd.DataFrame, pd.Series, pd.Series]:
        """
        Full preprocessing pipeline for training data.
        
        Returns:
            X: Feature dataframe
            y_binary: Binary target (is_attack)
            y_original: Original target labels
        """
        logger.info("Starting training data preparation...")
        
        # Analyze distribution
        self.analyze_class_distribution(df)
        
        # Create binary target
        df = self.create_binary_target(df)
        
        # Store original target
        y_original = df[self.target_column].copy() if self.target_column in df.columns else None
        y_binary = df['is_attack'].copy()
        
        # Encode categorical
        df = self.encode_categorical(df, fit=True)
        
        # Get feature columns
        feature_cols = self.get_feature_columns(df)
        
        # Scale features
        df = self.scale_features(df, feature_cols, fit=True)
        
        # Extract features
        X = df[feature_cols]
        
        logger.info(f"Prepared {len(X)} samples with {len(feature_cols)} features")
        
        return X, y_binary, y_original
    
    def prepare_inference_data(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        Preprocessing pipeline for inference data.
        
        Returns:
            X: Feature dataframe ready for prediction
        """
        logger.info("Starting inference data preparation...")
        
        # Encode categorical
        df = self.encode_categorical(df, fit=False)
        
        # Get feature columns
        feature_cols = self.get_feature_columns(df)
        
        # Scale features
        df = self.scale_features(df, feature_cols, fit=False)
        
        # Extract features
        X = df[feature_cols]
        
        logger.info(f"Prepared {len(X)} samples for inference")
        
        return X
    
    def save_processors(self, path: Optional[str] = None):
        """Save encoders and scaler for production use."""
        path = path or self.models_dir
        os.makedirs(path, exist_ok=True)
        
        # Save label encoders
        encoders_path = os.path.join(path, 'label_encoders.joblib')
        joblib.dump(self.label_encoders, encoders_path)
        logger.info(f"Saved label encoders to {encoders_path}")
        
        # Save scaler
        if self.scaler is not None:
            scaler_path = os.path.join(path, 'scaler.joblib')
            joblib.dump(self.scaler, scaler_path)
            logger.info(f"Saved scaler to {scaler_path}")
    
    def load_processors(self, path: Optional[str] = None):
        """Load encoders and scaler from saved files."""
        path = path or self.models_dir
        
        # Load label encoders
        encoders_path = os.path.join(path, 'label_encoders.joblib')
        if os.path.exists(encoders_path):
            self.label_encoders = joblib.load(encoders_path)
            logger.info(f"Loaded label encoders from {encoders_path}")
        
        # Load scaler
        scaler_path = os.path.join(path, 'scaler.joblib')
        if os.path.exists(scaler_path):
            self.scaler = joblib.load(scaler_path)
            logger.info(f"Loaded scaler from {scaler_path}")
    
    def get_sample_data(self, df: pd.DataFrame, n_samples: int = 5) -> pd.DataFrame:
        """Get sample data for testing/demo purposes."""
        return df.sample(n=min(n_samples, len(df)), random_state=42)


def main():
    """Test the data processing pipeline."""
    processor = DataProcessor()
    
    # Load training data
    train_df = processor.load_data('data/Train_data.csv')
    
    # Prepare data
    X, y_binary, y_original = processor.prepare_train_data(train_df)
    
    print(f"\nFeature shape: {X.shape}")
    print(f"Binary target distribution:\n{y_binary.value_counts()}")
    
    # Save processors
    processor.save_processors()


if __name__ == "__main__":
    main()
