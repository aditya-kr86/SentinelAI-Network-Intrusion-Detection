"""
Inference Module for Network Intrusion Detection System
=======================================================
Handles real-time predictions with:
- Dual-stage inference pipeline
- SHAP-based explainability
- Confidence scoring
- Feature contribution analysis

Author: Network Security AI Team
Version: 1.0.0
"""

import os
import json
import numpy as np
import pandas as pd
from typing import Dict, List, Optional, Tuple, Any
import joblib
import logging
from datetime import datetime

# SHAP for explainability
import shap

# Import local modules
import sys
sys.path.append(os.path.dirname(os.path.abspath(__file__)))
from data_processing import DataProcessor
from feature_engineering import FeatureEngineer

# Configure logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)


class IntrusionDetector:
    """
    Production-grade inference engine for network intrusion detection.
    
    Features:
    - Dual-stage prediction (binary + type classification)
    - SHAP-based explainability
    - Confidence scoring
    - Batch and single prediction support
    """
    
    def __init__(self, models_dir: str = "models"):
        self.models_dir = models_dir
        
        # Models
        self.stage1_model = None
        self.stage2_model = None
        
        # Threshold (configurable via env variable)
        self.threshold = float(os.environ.get('DETECTION_THRESHOLD', '0.5'))
        
        # Processing pipeline
        self.data_processor = DataProcessor(models_dir=models_dir)
        self.feature_engineer = FeatureEngineer()
        
        # SHAP explainer
        self.explainer = None
        
        # Feature names
        self.feature_names: List[str] = []
        
        # Metadata
        self.metadata: Dict = {}
        
        # Model loaded flag
        self._is_loaded = False
    
    def load(self) -> bool:
        """
        Load models and initialize explainer.
        
        Returns:
            True if successful, False otherwise
        """
        try:
            # Load Stage 1 model
            stage1_path = os.path.join(self.models_dir, 'stage1_model.joblib')
            if not os.path.exists(stage1_path):
                logger.error(f"Stage 1 model not found at {stage1_path}")
                return False
            self.stage1_model = joblib.load(stage1_path)
            logger.info("Loaded Stage 1 model")
            
            # Load Stage 2 model
            stage2_path = os.path.join(self.models_dir, 'stage2_model.joblib')
            if os.path.exists(stage2_path):
                self.stage2_model = joblib.load(stage2_path)
                logger.info("Loaded Stage 2 model")
            
            # Load threshold config
            threshold_path = os.path.join(self.models_dir, 'threshold_config.json')
            if os.path.exists(threshold_path):
                with open(threshold_path, 'r') as f:
                    config = json.load(f)
                    env_threshold = os.environ.get('DETECTION_THRESHOLD')
                    if env_threshold:
                        self.threshold = float(env_threshold)
                    else:
                        self.threshold = config.get('stage1_threshold', 0.5)
                logger.info(f"Using threshold: {self.threshold}")
            
            # Load metadata
            metadata_path = os.path.join(self.models_dir, 'metadata.json')
            if os.path.exists(metadata_path):
                with open(metadata_path, 'r') as f:
                    self.metadata = json.load(f)
                    self.feature_names = self.metadata.get('feature_names', [])
            
            # Load data processors
            self.data_processor.load_processors(self.models_dir)
            
            # Initialize SHAP explainer (lazy loading)
            # Will be initialized on first explain call
            
            self._is_loaded = True
            logger.info("Inference engine initialized successfully")
            return True
            
        except Exception as e:
            logger.error(f"Failed to load models: {e}")
            return False
    
    def _initialize_explainer(self, X_sample: pd.DataFrame):
        """Initialize SHAP explainer with a sample of data."""
        if self.explainer is None:
            try:
                # Use TreeExplainer for tree-based models
                self.explainer = shap.TreeExplainer(self.stage1_model)
                logger.info("SHAP explainer initialized")
            except Exception as e:
                logger.warning(f"Could not initialize TreeExplainer, using KernelExplainer: {e}")
                # Fallback to KernelExplainer
                self.explainer = shap.KernelExplainer(
                    self.stage1_model.predict_proba,
                    X_sample.iloc[:100]  # Use subset as background
                )
    
    def preprocess(self, data: Dict) -> pd.DataFrame:
        """
        Preprocess raw input data for prediction.
        
        Args:
            data: Dictionary of feature values
            
        Returns:
            Preprocessed dataframe ready for prediction
        """
        # Convert to dataframe
        df = pd.DataFrame([data])
        
        # Feature engineering
        df = self.feature_engineer.engineer_features(df)
        
        # Apply data processing (encoding, scaling)
        X = self.data_processor.prepare_inference_data(df)
        
        return X
    
    def predict(self, data: Dict) -> Dict[str, Any]:
        """
        Make prediction on single sample with full explanation.
        
        Args:
            data: Dictionary of raw feature values
            
        Returns:
            Prediction result with confidence and explanation
        """
        if not self._is_loaded:
            raise RuntimeError("Model not loaded. Call load() first.")
        
        start_time = datetime.now()
        
        # Preprocess
        X = self.preprocess(data)
        
        # Stage 1: Binary classification
        proba = self.stage1_model.predict_proba(X)[0]
        attack_probability = proba[1]
        is_attack = attack_probability >= self.threshold
        
        result = {
            'prediction': 'attack' if is_attack else 'normal',
            'is_attack': bool(is_attack),
            'confidence': float(max(proba)),
            'attack_probability': float(attack_probability),
            'threshold_used': self.threshold,
            'inference_time_ms': (datetime.now() - start_time).total_seconds() * 1000
        }
        
        # Stage 2: Attack type (if attack detected)
        if is_attack and self.stage2_model is not None:
            stage2_proba = self.stage2_model.predict_proba(X)[0]
            result['stage2_confidence'] = float(max(stage2_proba))
        
        # Risk level
        result['risk_level'] = self._calculate_risk_level(attack_probability)
        
        return result
    
    def predict_with_explanation(self, data: Dict) -> Dict[str, Any]:
        """
        Make prediction with SHAP-based explanation.
        
        This provides interpretable insights into why the model
        made its prediction - crucial for security analysts.
        
        Args:
            data: Dictionary of raw feature values
            
        Returns:
            Prediction with feature contributions
        """
        if not self._is_loaded:
            raise RuntimeError("Model not loaded. Call load() first.")
        
        # Get base prediction
        result = self.predict(data)
        
        # Preprocess for explanation
        X = self.preprocess(data)
        
        # Initialize explainer if needed
        self._initialize_explainer(X)
        
        # Calculate SHAP values
        try:
            shap_values = self.explainer.shap_values(X)
            
            # For binary classification, get values for positive class
            if isinstance(shap_values, list):
                shap_values = shap_values[1]  # Class 1 (attack)
            
            # Get feature contributions
            feature_contributions = []
            for i, (name, value) in enumerate(zip(self.feature_names, shap_values[0])):
                feature_contributions.append({
                    'feature': name,
                    'shap_value': float(value),
                    'impact': 'increases_risk' if value > 0 else 'decreases_risk',
                    'importance': abs(float(value))
                })
            
            # Sort by importance
            feature_contributions.sort(key=lambda x: x['importance'], reverse=True)
            
            result['explanation'] = {
                'top_factors': feature_contributions[:10],
                'risk_increasing_factors': [
                    f for f in feature_contributions[:5] 
                    if f['impact'] == 'increases_risk'
                ],
                'risk_decreasing_factors': [
                    f for f in feature_contributions[:5] 
                    if f['impact'] == 'decreases_risk'
                ],
                'base_value': float(self.explainer.expected_value[1]) if isinstance(
                    self.explainer.expected_value, np.ndarray
                ) else float(self.explainer.expected_value)
            }
            
        except Exception as e:
            logger.warning(f"Could not generate explanation: {e}")
            result['explanation'] = {'error': str(e)}
        
        return result
    
    def predict_batch(self, data_list: List[Dict]) -> List[Dict]:
        """
        Make predictions on multiple samples.
        
        Args:
            data_list: List of feature dictionaries
            
        Returns:
            List of prediction results
        """
        results = []
        for data in data_list:
            result = self.predict(data)
            results.append(result)
        return results
    
    def _calculate_risk_level(self, probability: float) -> str:
        """Calculate risk level based on attack probability."""
        if probability >= 0.9:
            return 'critical'
        elif probability >= 0.7:
            return 'high'
        elif probability >= 0.5:
            return 'medium'
        elif probability >= 0.3:
            return 'low'
        else:
            return 'minimal'
    
    def get_feature_importance(self, top_n: int = 20) -> List[Dict]:
        """
        Get global feature importance from the model.
        
        Args:
            top_n: Number of top features to return
            
        Returns:
            List of feature importance dictionaries
        """
        if not self._is_loaded:
            raise RuntimeError("Model not loaded. Call load() first.")
        
        importance = self.stage1_model.feature_importances_
        
        feature_importance = []
        for name, imp in zip(self.feature_names, importance):
            feature_importance.append({
                'feature': name,
                'importance': float(imp)
            })
        
        feature_importance.sort(key=lambda x: x['importance'], reverse=True)
        return feature_importance[:top_n]
    
    def get_model_info(self) -> Dict:
        """Get model metadata and configuration."""
        return {
            'is_loaded': self._is_loaded,
            'threshold': self.threshold,
            'n_features': len(self.feature_names),
            'training_date': self.metadata.get('training_date'),
            'cv_auc': self.metadata.get('cv_auc_mean'),
            'models_dir': self.models_dir
        }
    
    def explain_prediction(self, data: Dict) -> str:
        """
        Generate human-readable explanation of prediction.
        
        Args:
            data: Feature dictionary
            
        Returns:
            Human-readable explanation string
        """
        result = self.predict_with_explanation(data)
        
        lines = []
        lines.append(f"{'='*50}")
        lines.append("INTRUSION DETECTION ANALYSIS")
        lines.append(f"{'='*50}")
        lines.append(f"\nPrediction: {result['prediction'].upper()}")
        lines.append(f"Risk Level: {result['risk_level'].upper()}")
        lines.append(f"Attack Probability: {result['attack_probability']:.2%}")
        lines.append(f"Confidence: {result['confidence']:.2%}")
        
        if 'explanation' in result and 'top_factors' in result['explanation']:
            lines.append(f"\n{'='*50}")
            lines.append("TOP FACTORS INFLUENCING PREDICTION")
            lines.append(f"{'='*50}")
            
            for factor in result['explanation']['top_factors'][:5]:
                direction = "↑" if factor['impact'] == 'increases_risk' else "↓"
                lines.append(f"  {direction} {factor['feature']}: {factor['shap_value']:.4f}")
            
            if result['is_attack']:
                lines.append(f"\n⚠️ WARNING: Traffic pattern indicates potential intrusion!")
                lines.append("Key risk indicators:")
                for factor in result['explanation'].get('risk_increasing_factors', [])[:3]:
                    lines.append(f"  • {factor['feature']}")
        
        return "\n".join(lines)


# Global detector instance for API
_detector_instance: Optional[IntrusionDetector] = None


def get_detector() -> IntrusionDetector:
    """Get or create global detector instance."""
    global _detector_instance
    if _detector_instance is None:
        _detector_instance = IntrusionDetector()
        _detector_instance.load()
    return _detector_instance


def main():
    """Test inference with sample data."""
    import argparse
    
    parser = argparse.ArgumentParser(description='Network Intrusion Detection Inference')
    parser.add_argument('--models-dir', type=str, default='models', help='Model directory')
    
    args = parser.parse_args()
    
    # Initialize detector
    detector = IntrusionDetector(models_dir=args.models_dir)
    detector.load()
    
    # Sample test data (normal traffic)
    sample_normal = {
        'duration': 0,
        'protocol_type': 'tcp',
        'service': 'http',
        'flag': 'SF',
        'src_bytes': 232,
        'dst_bytes': 8153,
        'land': 0,
        'wrong_fragment': 0,
        'urgent': 0,
        'hot': 0,
        'num_failed_logins': 0,
        'logged_in': 1,
        'num_compromised': 0,
        'root_shell': 0,
        'su_attempted': 0,
        'num_root': 0,
        'num_file_creations': 0,
        'num_shells': 0,
        'num_access_files': 0,
        'num_outbound_cmds': 0,
        'is_host_login': 0,
        'is_guest_login': 0,
        'count': 5,
        'srv_count': 5,
        'serror_rate': 0.2,
        'srv_serror_rate': 0.2,
        'rerror_rate': 0,
        'srv_rerror_rate': 0,
        'same_srv_rate': 1,
        'diff_srv_rate': 0,
        'srv_diff_host_rate': 0,
        'dst_host_count': 30,
        'dst_host_srv_count': 255,
        'dst_host_same_srv_rate': 1,
        'dst_host_diff_srv_rate': 0,
        'dst_host_same_src_port_rate': 0.03,
        'dst_host_srv_diff_host_rate': 0.04,
        'dst_host_serror_rate': 0.03,
        'dst_host_srv_serror_rate': 0.01,
        'dst_host_rerror_rate': 0,
        'dst_host_srv_rerror_rate': 0.01
    }
    
    # Sample test data (potential attack)
    sample_attack = {
        'duration': 0,
        'protocol_type': 'tcp',
        'service': 'private',
        'flag': 'S0',
        'src_bytes': 0,
        'dst_bytes': 0,
        'land': 0,
        'wrong_fragment': 0,
        'urgent': 0,
        'hot': 0,
        'num_failed_logins': 0,
        'logged_in': 0,
        'num_compromised': 0,
        'root_shell': 0,
        'su_attempted': 0,
        'num_root': 0,
        'num_file_creations': 0,
        'num_shells': 0,
        'num_access_files': 0,
        'num_outbound_cmds': 0,
        'is_host_login': 0,
        'is_guest_login': 0,
        'count': 123,
        'srv_count': 6,
        'serror_rate': 1,
        'srv_serror_rate': 1,
        'rerror_rate': 0,
        'srv_rerror_rate': 0,
        'same_srv_rate': 0.05,
        'diff_srv_rate': 0.07,
        'srv_diff_host_rate': 0,
        'dst_host_count': 255,
        'dst_host_srv_count': 26,
        'dst_host_same_srv_rate': 0.1,
        'dst_host_diff_srv_rate': 0.05,
        'dst_host_same_src_port_rate': 0,
        'dst_host_srv_diff_host_rate': 0,
        'dst_host_serror_rate': 1,
        'dst_host_srv_serror_rate': 1,
        'dst_host_rerror_rate': 0,
        'dst_host_srv_rerror_rate': 0
    }
    
    print("\n" + "="*60)
    print("TEST 1: Normal Traffic")
    print("="*60)
    print(detector.explain_prediction(sample_normal))
    
    print("\n" + "="*60)
    print("TEST 2: Potential Attack Traffic")
    print("="*60)
    print(detector.explain_prediction(sample_attack))
    
    # Feature importance
    print("\n" + "="*60)
    print("TOP 10 FEATURE IMPORTANCE")
    print("="*60)
    for f in detector.get_feature_importance(10):
        print(f"  {f['feature']}: {f['importance']:.4f}")


if __name__ == "__main__":
    main()
