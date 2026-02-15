"""
Training Module for Network Intrusion Detection System
======================================================
Implements dual-stage modeling approach:
- Stage 1: Binary classification (Normal vs Attack)
- Stage 2: Multi-class classification (Attack type)

Features:
- Imbalance handling with scale_pos_weight
- Precision-Recall optimization
- Threshold tuning for high recall
- Cross-validation
- Model versioning

Author: Network Security AI Team
Version: 1.0.0
"""

import os
import json
import joblib
import numpy as np
import pandas as pd
from datetime import datetime
from typing import Tuple, Dict, Optional, Any

from sklearn.model_selection import train_test_split, StratifiedKFold, cross_val_score
from sklearn.ensemble import RandomForestClassifier, GradientBoostingClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    classification_report, confusion_matrix, roc_auc_score,
    precision_recall_curve, f1_score, recall_score, precision_score
)
import xgboost as xgb
import logging

# Import local modules
import sys
sys.path.append(os.path.dirname(os.path.abspath(__file__)))
from data_processing import DataProcessor
from feature_engineering import FeatureEngineer

# Configure logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)


class DualStageTrainer:
    """
    Professional dual-stage training pipeline for network intrusion detection.
    
    Stage 1: Binary classifier - Is the connection an attack?
    Stage 2: Multi-class classifier - What type of attack?
    
    This mimics real industrial pipeline architecture.
    """
    
    def __init__(self, models_dir: str = "models", random_state: int = 42):
        self.models_dir = models_dir
        self.random_state = random_state
        
        # Models
        self.stage1_model = None
        self.stage2_model = None
        
        # Thresholds
        self.stage1_threshold = 0.5  # Will be optimized
        
        # Processing pipeline
        self.data_processor = DataProcessor(models_dir=models_dir)
        self.feature_engineer = FeatureEngineer()
        
        # Training metadata
        self.training_metadata: Dict[str, Any] = {}
        
        # Create models directory
        os.makedirs(models_dir, exist_ok=True)
    
    def calculate_scale_pos_weight(self, y: pd.Series) -> float:
        """
        Calculate scale_pos_weight for imbalanced data.
        This is crucial for handling class imbalance.
        
        Formula: negative_samples / positive_samples
        """
        negative = (y == 0).sum()
        positive = (y == 1).sum()
        
        if positive == 0:
            return 1.0
        
        weight = negative / positive
        logger.info(f"Calculated scale_pos_weight: {weight:.4f}")
        return weight
    
    def find_optimal_threshold(
        self, 
        y_true: np.ndarray, 
        y_proba: np.ndarray,
        target_recall: float = 0.95
    ) -> Tuple[float, Dict]:
        """
        Find optimal decision threshold for high recall.
        
        In intrusion detection, we prioritize recall because:
        - False Negative = Missed attack = Potential breach
        - False Positive = False alarm = Inconvenience
        
        Args:
            y_true: True labels
            y_proba: Predicted probabilities
            target_recall: Target recall rate (default 0.95)
            
        Returns:
            optimal_threshold: Best threshold
            metrics: Dictionary of metrics at optimal threshold
        """
        precisions, recalls, thresholds = precision_recall_curve(y_true, y_proba)
        
        # Find threshold that achieves target recall
        recall_idx = np.where(recalls >= target_recall)[0]
        
        if len(recall_idx) == 0:
            # If target recall not achievable, use lowest threshold
            optimal_threshold = thresholds[0] if len(thresholds) > 0 else 0.5
        else:
            # Find best F1 score among thresholds that achieve target recall
            best_f1 = 0
            optimal_threshold = 0.5
            
            for idx in recall_idx:
                if idx < len(thresholds):
                    threshold = thresholds[idx]
                    y_pred = (y_proba >= threshold).astype(int)
                    f1 = f1_score(y_true, y_pred)
                    
                    if f1 > best_f1:
                        best_f1 = f1
                        optimal_threshold = threshold
        
        # Calculate metrics at optimal threshold
        y_pred_optimal = (y_proba >= optimal_threshold).astype(int)
        metrics = {
            'threshold': optimal_threshold,
            'recall': recall_score(y_true, y_pred_optimal),
            'precision': precision_score(y_true, y_pred_optimal),
            'f1': f1_score(y_true, y_pred_optimal)
        }
        
        logger.info(f"Optimal threshold: {optimal_threshold:.4f}")
        logger.info(f"  Recall: {metrics['recall']:.4f}")
        logger.info(f"  Precision: {metrics['precision']:.4f}")
        logger.info(f"  F1: {metrics['f1']:.4f}")
        
        return optimal_threshold, metrics
    
    def train_stage1(
        self, 
        X_train: pd.DataFrame, 
        y_train: pd.Series,
        X_val: pd.DataFrame,
        y_val: pd.Series
    ) -> Dict:
        """
        Train Stage 1: Binary Classification Model
        
        Goal: Detect if connection is an attack (high recall priority)
        """
        logger.info("=" * 60)
        logger.info("STAGE 1: BINARY CLASSIFICATION (Normal vs Attack)")
        logger.info("=" * 60)
        
        # Calculate class weight for imbalance
        scale_pos_weight = self.calculate_scale_pos_weight(y_train)
        
        # Initialize XGBoost with imbalance handling
        self.stage1_model = xgb.XGBClassifier(
            n_estimators=200,
            max_depth=8,
            learning_rate=0.1,
            scale_pos_weight=scale_pos_weight,
            subsample=0.8,
            colsample_bytree=0.8,
            random_state=self.random_state,
            eval_metric='auc',
            early_stopping_rounds=20,
            n_jobs=-1
        )
        
        # Train with early stopping
        logger.info("Training Stage 1 model...")
        self.stage1_model.fit(
            X_train, y_train,
            eval_set=[(X_val, y_val)],
            verbose=False
        )
        
        # Get predictions
        y_train_proba = self.stage1_model.predict_proba(X_train)[:, 1]
        y_val_proba = self.stage1_model.predict_proba(X_val)[:, 1]
        
        # Find optimal threshold for high recall
        self.stage1_threshold, threshold_metrics = self.find_optimal_threshold(
            y_val, y_val_proba, target_recall=0.95
        )
        
        # Calculate AUC
        train_auc = roc_auc_score(y_train, y_train_proba)
        val_auc = roc_auc_score(y_val, y_val_proba)
        
        logger.info(f"Stage 1 AUC - Train: {train_auc:.4f}, Val: {val_auc:.4f}")
        
        # Final predictions with optimal threshold
        y_val_pred = (y_val_proba >= self.stage1_threshold).astype(int)
        
        results = {
            'train_auc': train_auc,
            'val_auc': val_auc,
            'optimal_threshold': self.stage1_threshold,
            'threshold_metrics': threshold_metrics,
            'confusion_matrix': confusion_matrix(y_val, y_val_pred).tolist(),
            'classification_report': classification_report(y_val, y_val_pred, output_dict=True)
        }
        
        # Calculate business impact metrics
        tn, fp, fn, tp = confusion_matrix(y_val, y_val_pred).ravel()
        results['false_negative_rate'] = fn / (fn + tp) if (fn + tp) > 0 else 0
        results['false_positive_rate'] = fp / (fp + tn) if (fp + tn) > 0 else 0
        
        logger.info(f"False Negative Rate: {results['false_negative_rate']:.4f}")
        logger.info(f"False Positive Rate: {results['false_positive_rate']:.4f}")
        
        return results
    
    def train_stage2(
        self,
        X_train: pd.DataFrame,
        y_train: pd.Series,
        X_val: pd.DataFrame,
        y_val: pd.Series,
        attack_mask_train: pd.Series,
        attack_mask_val: pd.Series
    ) -> Dict:
        """
        Train Stage 2: Multi-class Classification Model
        
        Goal: Classify attack type (only for detected attacks)
        Note: This model is activated only when Stage 1 predicts attack
        """
        logger.info("=" * 60)
        logger.info("STAGE 2: ATTACK TYPE CLASSIFICATION")
        logger.info("=" * 60)
        
        # Filter only attack samples
        X_train_attacks = X_train[attack_mask_train]
        y_train_attacks = y_train[attack_mask_train]
        X_val_attacks = X_val[attack_mask_val]
        y_val_attacks = y_val[attack_mask_val]
        
        logger.info(f"Attack samples - Train: {len(X_train_attacks)}, Val: {len(X_val_attacks)}")
        
        # For binary classification (normal vs anomaly data), Stage 2 becomes
        # a secondary verification model
        # In production with multi-class attack types, this would classify attack categories
        
        self.stage2_model = xgb.XGBClassifier(
            n_estimators=150,
            max_depth=6,
            learning_rate=0.1,
            subsample=0.8,
            colsample_bytree=0.8,
            random_state=self.random_state,
            n_jobs=-1
        )
        
        # Train Stage 2 model
        logger.info("Training Stage 2 model...")
        
        if len(X_train_attacks) > 0 and len(np.unique(y_train_attacks)) > 1:
            self.stage2_model.fit(X_train_attacks, y_train_attacks, verbose=False)
            
            # Evaluate
            y_val_pred = self.stage2_model.predict(X_val_attacks)
            
            results = {
                'train_samples': len(X_train_attacks),
                'val_samples': len(X_val_attacks),
                'classification_report': classification_report(y_val_attacks, y_val_pred, output_dict=True)
            }
        else:
            # If insufficient data, use Stage 1 model as Stage 2
            logger.warning("Insufficient attack data for Stage 2, using Stage 1 model")
            self.stage2_model = self.stage1_model
            results = {
                'train_samples': len(X_train_attacks),
                'val_samples': len(X_val_attacks),
                'note': 'Using Stage 1 model due to insufficient attack data'
            }
        
        return results
    
    def train(self, data_path: str, test_size: float = 0.2) -> Dict:
        """
        Main training pipeline.
        
        Args:
            data_path: Path to training data
            test_size: Validation split ratio
            
        Returns:
            Training results dictionary
        """
        logger.info("=" * 60)
        logger.info("NETWORK INTRUSION DETECTION - TRAINING PIPELINE")
        logger.info("=" * 60)
        
        start_time = datetime.now()
        
        # Load data
        df = self.data_processor.load_data(data_path)
        
        # Feature engineering
        df = self.feature_engineer.engineer_features(df)
        
        # Prepare data
        X, y_binary, y_original = self.data_processor.prepare_train_data(df)
        
        # Split data
        X_train, X_val, y_train, y_val = train_test_split(
            X, y_binary,
            test_size=test_size,
            random_state=self.random_state,
            stratify=y_binary
        )
        
        logger.info(f"Train samples: {len(X_train)}, Val samples: {len(X_val)}")
        
        # Train Stage 1
        stage1_results = self.train_stage1(X_train, y_train, X_val, y_val)
        
        # Train Stage 2 (on attack samples only)
        attack_mask_train = y_train == 1
        attack_mask_val = y_val == 1
        stage2_results = self.train_stage2(
            X_train, y_train, X_val, y_val,
            attack_mask_train, attack_mask_val
        )
        
        # Cross-validation for Stage 1 (use a fresh model without early stopping)
        logger.info("\nPerforming 5-fold cross-validation...")
        cv_model = xgb.XGBClassifier(
            n_estimators=100,
            max_depth=8,
            learning_rate=0.1,
            scale_pos_weight=self.calculate_scale_pos_weight(y_binary),
            subsample=0.8,
            colsample_bytree=0.8,
            random_state=self.random_state,
            eval_metric='auc',
            n_jobs=-1
        )
        cv_scores = cross_val_score(
            cv_model, X, y_binary,
            cv=StratifiedKFold(n_splits=5, shuffle=True, random_state=self.random_state),
            scoring='roc_auc',
            n_jobs=-1
        )
        
        logger.info(f"CV AUC: {cv_scores.mean():.4f} (+/- {cv_scores.std() * 2:.4f})")
        
        # Compile training metadata
        end_time = datetime.now()
        self.training_metadata = {
            'training_date': start_time.isoformat(),
            'training_duration_seconds': (end_time - start_time).total_seconds(),
            'data_path': data_path,
            'train_samples': len(X_train),
            'val_samples': len(X_val),
            'n_features': X.shape[1],
            'feature_names': X.columns.tolist(),
            'stage1': stage1_results,
            'stage2': stage2_results,
            'cv_auc_mean': cv_scores.mean(),
            'cv_auc_std': cv_scores.std(),
            'optimal_threshold': self.stage1_threshold
        }
        
        # Save everything
        self.save_models()
        
        logger.info("=" * 60)
        logger.info("TRAINING COMPLETE")
        logger.info("=" * 60)
        
        return self.training_metadata
    
    def save_models(self):
        """Save trained models and metadata."""
        # Create versioned folder
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        version_dir = os.path.join(self.models_dir, f"v_{timestamp}")
        os.makedirs(version_dir, exist_ok=True)
        
        # Create latest folder
        latest_dir = os.path.join(self.models_dir, "latest")
        os.makedirs(latest_dir, exist_ok=True)
        
        # Save models to versioned folder
        joblib.dump(self.stage1_model, os.path.join(version_dir, 'stage1_model.joblib'))
        joblib.dump(self.stage2_model, os.path.join(version_dir, 'stage2_model.joblib'))
        
        # Save to latest folder (primary location for inference)
        joblib.dump(self.stage1_model, os.path.join(latest_dir, 'stage1_model.joblib'))
        joblib.dump(self.stage2_model, os.path.join(latest_dir, 'stage2_model.joblib'))
        
        # Save metadata to both locations
        metadata_path = os.path.join(version_dir, 'metadata.json')
        with open(metadata_path, 'w') as f:
            json.dump(self.training_metadata, f, indent=2, default=str)
        
        with open(os.path.join(latest_dir, 'metadata.json'), 'w') as f:
            json.dump(self.training_metadata, f, indent=2, default=str)
        
        # Save threshold to latest
        threshold_config = {
            'stage1_threshold': float(self.stage1_threshold)
        }
        with open(os.path.join(latest_dir, 'threshold_config.json'), 'w') as f:
            json.dump(threshold_config, f, indent=2)
        
        # Save data processors to latest
        self.data_processor.save_processors(latest_dir)
        
        logger.info(f"Models saved to {version_dir}")
        logger.info(f"Latest models in {latest_dir}")
    
    def get_feature_importance(self, top_n: int = 20) -> pd.DataFrame:
        """Get feature importance from Stage 1 model."""
        if self.stage1_model is None:
            raise ValueError("Model not trained yet")
        
        feature_names = self.training_metadata.get('feature_names', [])
        importance = self.stage1_model.feature_importances_
        
        importance_df = pd.DataFrame({
            'feature': feature_names,
            'importance': importance
        }).sort_values('importance', ascending=False)
        
        return importance_df.head(top_n)


def main():
    """Train the dual-stage model."""
    import argparse
    
    parser = argparse.ArgumentParser(description='Train Network Intrusion Detection Model')
    parser.add_argument('--data', type=str, default='data/Train_data.csv', help='Path to training data')
    parser.add_argument('--models-dir', type=str, default='models', help='Directory to save models')
    parser.add_argument('--test-size', type=float, default=0.2, help='Validation split size')
    
    args = parser.parse_args()
    
    # Train model
    trainer = DualStageTrainer(models_dir=args.models_dir)
    results = trainer.train(args.data, test_size=args.test_size)
    
    # Print feature importance
    print("\n" + "=" * 60)
    print("TOP 20 FEATURE IMPORTANCE")
    print("=" * 60)
    print(trainer.get_feature_importance(20).to_string(index=False))


if __name__ == "__main__":
    main()
