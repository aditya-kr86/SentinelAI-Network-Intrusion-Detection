"""
Feature Engineering Module for Network Intrusion Detection System
=================================================================
Advanced feature creation for improved model performance.

This module implements ML engineer-level feature engineering:
- Traffic ratio features
- Byte transfer features
- Connection behavior features
- Statistical aggregations
- Log transforms for skewed features
- Interaction features

Author: Network Security AI Team
Version: 1.0.0
"""

import pandas as pd
import numpy as np
from typing import List, Tuple, Optional
import logging

# Configure logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)


class FeatureEngineer:
    """
    Advanced feature engineering for network intrusion detection.
    Creates domain-specific features that capture attack patterns.
    """
    
    def __init__(self):
        self.feature_names: List[str] = []
        self.engineered_features: List[str] = []
        
    def create_byte_transfer_features(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        Create byte transfer related features.
        These features help identify data exfiltration and unusual traffic patterns.
        """
        df = df.copy()
        
        # Byte ratio: src_bytes / (dst_bytes + 1) - identifies asymmetric traffic
        df['byte_ratio'] = df['src_bytes'] / (df['dst_bytes'] + 1)
        
        # Total bytes transferred
        df['total_bytes'] = df['src_bytes'] + df['dst_bytes']
        
        # Byte difference (can indicate attack direction)
        df['byte_diff'] = df['src_bytes'] - df['dst_bytes']
        
        # Log transform for skewed byte features
        df['log_src_bytes'] = np.log1p(df['src_bytes'])
        df['log_dst_bytes'] = np.log1p(df['dst_bytes'])
        df['log_total_bytes'] = np.log1p(df['total_bytes'])
        
        # Bytes per duration (traffic intensity)
        df['bytes_per_duration'] = df['total_bytes'] / (df['duration'] + 1)
        
        self.engineered_features.extend([
            'byte_ratio', 'total_bytes', 'byte_diff',
            'log_src_bytes', 'log_dst_bytes', 'log_total_bytes',
            'bytes_per_duration'
        ])
        
        logger.info(f"Created {7} byte transfer features")
        return df
    
    def create_connection_behavior_features(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        Create connection behavior features.
        These capture patterns in connection attempts and responses.
        """
        df = df.copy()
        
        # Service connection ratio
        df['srv_ratio'] = df['srv_count'] / (df['count'] + 1)
        
        # Error rate combination
        df['total_error_rate'] = df['serror_rate'] + df['rerror_rate']
        df['srv_total_error_rate'] = df['srv_serror_rate'] + df['srv_rerror_rate']
        
        # Same service rate analysis
        df['service_diversity'] = 1 - df['same_srv_rate']
        
        # Host behavior features
        df['host_srv_diff_ratio'] = df['dst_host_srv_diff_host_rate'] * df['dst_host_count']
        
        # Error rate at host level
        df['host_error_rate'] = df['dst_host_serror_rate'] + df['dst_host_rerror_rate']
        df['host_srv_error_rate'] = df['dst_host_srv_serror_rate'] + df['dst_host_srv_rerror_rate']
        
        self.engineered_features.extend([
            'srv_ratio', 'total_error_rate', 'srv_total_error_rate',
            'service_diversity', 'host_srv_diff_ratio',
            'host_error_rate', 'host_srv_error_rate'
        ])
        
        logger.info(f"Created {7} connection behavior features")
        return df
    
    def create_attack_pattern_features(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        Create features that specifically identify attack patterns.
        These are based on known attack signatures.
        """
        df = df.copy()
        
        # DOS attack indicator: high count + error rates
        df['dos_indicator'] = (df['count'] * df['serror_rate']).clip(upper=1000)
        
        # Probe indicator: many different services
        df['probe_indicator'] = df['diff_srv_rate'] * df['count']
        
        # Privileged access indicator
        df['privilege_indicator'] = (
            df['num_root'] + 
            df['su_attempted'] * 2 + 
            df['root_shell'] * 3
        )
        
        # Failed login indicator
        df['failed_access_indicator'] = (
            df['num_failed_logins'] + 
            df['hot'] * 0.5
        )
        
        # Connection rejection rate
        df['rejection_indicator'] = (
            df['rerror_rate'] * df['count']
        )
        
        # Suspicious activity score (composite)
        df['suspicious_score'] = (
            df['num_compromised'] * 3 +
            df['num_shells'] * 5 +
            df['num_access_files'] * 2 +
            df['num_file_creations'] * 1
        )
        
        self.engineered_features.extend([
            'dos_indicator', 'probe_indicator', 'privilege_indicator',
            'failed_access_indicator', 'rejection_indicator', 'suspicious_score'
        ])
        
        logger.info(f"Created {6} attack pattern features")
        return df
    
    def create_statistical_features(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        Create statistical aggregation features.
        These capture statistical properties of the traffic.
        """
        df = df.copy()
        
        # Host-based statistics
        df['host_srv_density'] = df['dst_host_srv_count'] / (df['dst_host_count'] + 1)
        
        # Rate variability
        df['rate_variability'] = np.abs(df['same_srv_rate'] - df['diff_srv_rate'])
        
        # Host same srv rate deviation
        df['host_srv_rate_diff'] = np.abs(
            df['dst_host_same_srv_rate'] - df['dst_host_diff_srv_rate']
        )
        
        # Port concentration
        df['port_concentration'] = df['dst_host_same_src_port_rate'] * df['dst_host_count']
        
        self.engineered_features.extend([
            'host_srv_density', 'rate_variability',
            'host_srv_rate_diff', 'port_concentration'
        ])
        
        logger.info(f"Created {4} statistical features")
        return df
    
    def create_interaction_features(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        Create interaction features between important variables.
        These capture non-linear relationships.
        """
        df = df.copy()
        
        # Duration × Byte interactions
        df['duration_bytes_interaction'] = df['duration'] * df['total_bytes'] if 'total_bytes' in df.columns else df['duration'] * (df['src_bytes'] + df['dst_bytes'])
        
        # Count × Error rate interactions
        df['count_error_interaction'] = df['count'] * df['total_error_rate'] if 'total_error_rate' in df.columns else df['count'] * (df['serror_rate'] + df['rerror_rate'])
        
        # Host count × Service rate interaction
        df['host_service_interaction'] = df['dst_host_count'] * df['dst_host_same_srv_rate']
        
        # Logged in × Privilege interaction
        df['login_privilege_interaction'] = df['logged_in'] * (df['num_root'] + df['root_shell'])
        
        self.engineered_features.extend([
            'duration_bytes_interaction', 'count_error_interaction',
            'host_service_interaction', 'login_privilege_interaction'
        ])
        
        logger.info(f"Created {4} interaction features")
        return df
    
    def create_time_based_features(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        Create time-based features from duration.
        """
        df = df.copy()
        
        # Log duration
        df['log_duration'] = np.log1p(df['duration'])
        
        # Duration categories
        df['is_instant'] = (df['duration'] == 0).astype(int)
        df['is_long_connection'] = (df['duration'] > 300).astype(int)
        
        self.engineered_features.extend([
            'log_duration', 'is_instant', 'is_long_connection'
        ])
        
        logger.info(f"Created {3} time-based features")
        return df
    
    def engineer_features(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        Main feature engineering pipeline.
        Applies all feature engineering transformations.
        
        Args:
            df: Input dataframe with raw features
            
        Returns:
            Dataframe with all engineered features
        """
        logger.info("=" * 50)
        logger.info("FEATURE ENGINEERING PIPELINE")
        logger.info("=" * 50)
        
        original_cols = len(df.columns)
        self.engineered_features = []
        
        # Apply all feature engineering steps
        df = self.create_byte_transfer_features(df)
        df = self.create_connection_behavior_features(df)
        df = self.create_attack_pattern_features(df)
        df = self.create_statistical_features(df)
        df = self.create_interaction_features(df)
        df = self.create_time_based_features(df)
        
        # Handle any infinities or NaN from divisions
        df = df.replace([np.inf, -np.inf], 0)
        df = df.fillna(0)
        
        new_cols = len(df.columns)
        logger.info("=" * 50)
        logger.info(f"Total features: {original_cols} → {new_cols} (+{new_cols - original_cols})")
        logger.info(f"Engineered features: {len(self.engineered_features)}")
        logger.info("=" * 50)
        
        return df
    
    def get_engineered_feature_names(self) -> List[str]:
        """Return list of engineered feature names."""
        return self.engineered_features
    
    def get_feature_importance_groups(self) -> dict:
        """
        Group features by category for interpretability.
        """
        return {
            'byte_features': [
                'byte_ratio', 'total_bytes', 'byte_diff',
                'log_src_bytes', 'log_dst_bytes', 'log_total_bytes',
                'bytes_per_duration'
            ],
            'connection_features': [
                'srv_ratio', 'total_error_rate', 'srv_total_error_rate',
                'service_diversity', 'host_srv_diff_ratio',
                'host_error_rate', 'host_srv_error_rate'
            ],
            'attack_pattern_features': [
                'dos_indicator', 'probe_indicator', 'privilege_indicator',
                'failed_access_indicator', 'rejection_indicator', 'suspicious_score'
            ],
            'statistical_features': [
                'host_srv_density', 'rate_variability',
                'host_srv_rate_diff', 'port_concentration'
            ],
            'interaction_features': [
                'duration_bytes_interaction', 'count_error_interaction',
                'host_service_interaction', 'login_privilege_interaction'
            ],
            'time_features': [
                'log_duration', 'is_instant', 'is_long_connection'
            ]
        }


def main():
    """Test the feature engineering pipeline."""
    from data_processing import DataProcessor
    
    # Load data
    processor = DataProcessor()
    df = processor.load_data('data/Train_data.csv')
    
    # Engineer features
    engineer = FeatureEngineer()
    df_engineered = engineer.engineer_features(df)
    
    print(f"\nEngineered Features: {engineer.get_engineered_feature_names()}")
    print(f"\nDataframe shape: {df_engineered.shape}")


if __name__ == "__main__":
    main()
