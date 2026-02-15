"""
Evaluation Module for Network Intrusion Detection System
========================================================
Advanced evaluation beyond simple accuracy:
- ROC-AUC and PR curves
- Confusion matrix analysis
- False negative rate analysis
- Cost-sensitive evaluation
- Business impact analysis

Author: Network Security AI Team
Version: 1.0.0
"""

import os
import json
import numpy as np
import pandas as pd
import matplotlib.pyplot as plt
import seaborn as sns
from typing import Dict, Tuple, Optional
import joblib

from sklearn.metrics import (
    classification_report, confusion_matrix, roc_curve, auc,
    precision_recall_curve, average_precision_score, f1_score,
    recall_score, precision_score, roc_auc_score, accuracy_score
)
import logging

# Import local modules
import sys
sys.path.append(os.path.dirname(os.path.abspath(__file__)))
from data_processing import DataProcessor
from feature_engineering import FeatureEngineer

# Configure logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)


class ModelEvaluator:
    """
    Comprehensive model evaluation for production-grade intrusion detection.
    Goes beyond 'Accuracy = 96%' to provide business-relevant metrics.
    """
    
    def __init__(self, models_dir: str = "models", results_dir: str = "results"):
        self.models_dir = models_dir
        self.results_dir = results_dir
        
        # Load models and processors
        self.stage1_model = None
        self.stage2_model = None
        self.data_processor = DataProcessor(models_dir=models_dir)
        self.feature_engineer = FeatureEngineer()
        self.threshold = 0.5
        
        # Cost parameters for business impact analysis
        self.cost_config = {
            'false_negative_cost': 10000,  # Cost of missed attack (breach)
            'false_positive_cost': 100,    # Cost of false alarm (investigation)
            'true_positive_benefit': 5000,  # Benefit of catching attack
            'true_negative_benefit': 0      # Normal operation
        }
        
        # Create results directory
        os.makedirs(results_dir, exist_ok=True)
    
    def load_models(self):
        """Load trained models and configuration."""
        # Load models
        self.stage1_model = joblib.load(os.path.join(self.models_dir, 'stage1_model.joblib'))
        self.stage2_model = joblib.load(os.path.join(self.models_dir, 'stage2_model.joblib'))
        
        # Load threshold
        threshold_path = os.path.join(self.models_dir, 'threshold_config.json')
        if os.path.exists(threshold_path):
            with open(threshold_path, 'r') as f:
                config = json.load(f)
                self.threshold = config.get('stage1_threshold', 0.5)
        
        # Load data processors
        self.data_processor.load_processors(self.models_dir)
        
        logger.info("Models and configuration loaded successfully")
    
    def evaluate(
        self, 
        X: pd.DataFrame, 
        y_true: np.ndarray,
        save_plots: bool = True
    ) -> Dict:
        """
        Comprehensive evaluation of the model.
        
        Args:
            X: Feature dataframe
            y_true: True labels
            save_plots: Whether to save evaluation plots
            
        Returns:
            Dictionary of evaluation results
        """
        logger.info("=" * 60)
        logger.info("COMPREHENSIVE MODEL EVALUATION")
        logger.info("=" * 60)
        
        # Get predictions
        y_proba = self.stage1_model.predict_proba(X)[:, 1]
        y_pred = (y_proba >= self.threshold).astype(int)
        
        results = {}
        
        # Basic metrics
        results['accuracy'] = accuracy_score(y_true, y_pred)
        results['precision'] = precision_score(y_true, y_pred)
        results['recall'] = recall_score(y_true, y_pred)
        results['f1'] = f1_score(y_true, y_pred)
        results['roc_auc'] = roc_auc_score(y_true, y_proba)
        results['average_precision'] = average_precision_score(y_true, y_proba)
        
        # Confusion matrix
        cm = confusion_matrix(y_true, y_pred)
        tn, fp, fn, tp = cm.ravel()
        results['confusion_matrix'] = cm.tolist()
        
        # Critical rates
        results['false_negative_rate'] = fn / (fn + tp) if (fn + tp) > 0 else 0
        results['false_positive_rate'] = fp / (fp + tn) if (fp + tn) > 0 else 0
        results['true_positive_rate'] = tp / (tp + fn) if (tp + fn) > 0 else 0
        results['true_negative_rate'] = tn / (tn + fp) if (tn + fp) > 0 else 0
        
        # Cost analysis
        results['cost_analysis'] = self._calculate_cost_analysis(tn, fp, fn, tp)
        
        # Classification report
        results['classification_report'] = classification_report(y_true, y_pred, output_dict=True)
        
        # Log key results
        self._log_results(results)
        
        # Save plots
        if save_plots:
            self._generate_evaluation_plots(y_true, y_proba, y_pred)
        
        # Save results
        self._save_results(results)
        
        return results
    
    def _calculate_cost_analysis(
        self, 
        tn: int, 
        fp: int, 
        fn: int, 
        tp: int
    ) -> Dict:
        """
        Cost-sensitive evaluation.
        Calculates business impact of model predictions.
        """
        # Calculate costs
        fn_cost = fn * self.cost_config['false_negative_cost']
        fp_cost = fp * self.cost_config['false_positive_cost']
        tp_benefit = tp * self.cost_config['true_positive_benefit']
        
        # Net impact
        total_cost = fn_cost + fp_cost
        total_benefit = tp_benefit
        net_impact = total_benefit - total_cost
        
        # Compare with baseline (no model)
        total_attacks = tp + fn
        baseline_cost = total_attacks * self.cost_config['false_negative_cost']
        model_savings = baseline_cost - fn_cost
        
        analysis = {
            'false_negative_cost': fn_cost,
            'false_positive_cost': fp_cost,
            'true_positive_benefit': tp_benefit,
            'total_cost': total_cost,
            'total_benefit': total_benefit,
            'net_impact': net_impact,
            'baseline_cost_no_model': baseline_cost,
            'model_savings': model_savings,
            'cost_effectiveness_ratio': model_savings / total_cost if total_cost > 0 else float('inf')
        }
        
        logger.info("\n" + "=" * 40)
        logger.info("COST IMPACT ANALYSIS")
        logger.info("=" * 40)
        logger.info(f"False Negative Cost (Missed Attacks): ${fn_cost:,.2f}")
        logger.info(f"False Positive Cost (False Alarms): ${fp_cost:,.2f}")
        logger.info(f"Attacks Caught Benefit: ${tp_benefit:,.2f}")
        logger.info(f"Net Business Impact: ${net_impact:,.2f}")
        logger.info(f"Savings vs No Model: ${model_savings:,.2f}")
        logger.info("=" * 40)
        
        return analysis
    
    def _log_results(self, results: Dict):
        """Log key evaluation results."""
        logger.info("\n" + "=" * 40)
        logger.info("KEY METRICS")
        logger.info("=" * 40)
        logger.info(f"Accuracy: {results['accuracy']:.4f}")
        logger.info(f"Precision: {results['precision']:.4f}")
        logger.info(f"Recall: {results['recall']:.4f}")
        logger.info(f"F1 Score: {results['f1']:.4f}")
        logger.info(f"ROC-AUC: {results['roc_auc']:.4f}")
        logger.info(f"Average Precision: {results['average_precision']:.4f}")
        logger.info("=" * 40)
        logger.info("\nCRITICAL RATES FOR SECURITY:")
        logger.info(f"False Negative Rate: {results['false_negative_rate']:.4f}")
        logger.info(f"  (Missed attacks - THIS IS CRITICAL)")
        logger.info(f"False Positive Rate: {results['false_positive_rate']:.4f}")
        logger.info(f"  (False alarms)")
        logger.info("=" * 40)
    
    def _generate_evaluation_plots(
        self, 
        y_true: np.ndarray, 
        y_proba: np.ndarray,
        y_pred: np.ndarray
    ):
        """Generate comprehensive evaluation visualizations."""
        fig, axes = plt.subplots(2, 2, figsize=(14, 12))
        
        # 1. ROC Curve
        fpr, tpr, _ = roc_curve(y_true, y_proba)
        roc_auc = auc(fpr, tpr)
        
        axes[0, 0].plot(fpr, tpr, color='darkorange', lw=2, 
                       label=f'ROC curve (AUC = {roc_auc:.3f})')
        axes[0, 0].plot([0, 1], [0, 1], color='navy', lw=2, linestyle='--')
        axes[0, 0].fill_between(fpr, tpr, alpha=0.3, color='darkorange')
        axes[0, 0].set_xlim([0.0, 1.0])
        axes[0, 0].set_ylim([0.0, 1.05])
        axes[0, 0].set_xlabel('False Positive Rate', fontsize=12)
        axes[0, 0].set_ylabel('True Positive Rate', fontsize=12)
        axes[0, 0].set_title('ROC Curve', fontsize=14, fontweight='bold')
        axes[0, 0].legend(loc="lower right", fontsize=10)
        axes[0, 0].grid(True, alpha=0.3)
        
        # 2. Precision-Recall Curve
        precision, recall, thresholds = precision_recall_curve(y_true, y_proba)
        avg_precision = average_precision_score(y_true, y_proba)
        
        axes[0, 1].plot(recall, precision, color='green', lw=2,
                       label=f'PR curve (AP = {avg_precision:.3f})')
        axes[0, 1].fill_between(recall, precision, alpha=0.3, color='green')
        axes[0, 1].axhline(y=y_true.mean(), color='red', linestyle='--', 
                          label=f'Baseline (prevalence = {y_true.mean():.3f})')
        axes[0, 1].set_xlim([0.0, 1.0])
        axes[0, 1].set_ylim([0.0, 1.05])
        axes[0, 1].set_xlabel('Recall', fontsize=12)
        axes[0, 1].set_ylabel('Precision', fontsize=12)
        axes[0, 1].set_title('Precision-Recall Curve', fontsize=14, fontweight='bold')
        axes[0, 1].legend(loc="lower left", fontsize=10)
        axes[0, 1].grid(True, alpha=0.3)
        
        # 3. Confusion Matrix
        cm = confusion_matrix(y_true, y_pred)
        cm_normalized = cm.astype('float') / cm.sum(axis=1)[:, np.newaxis]
        
        sns.heatmap(cm, annot=True, fmt='d', cmap='Blues', ax=axes[1, 0],
                   xticklabels=['Normal', 'Attack'],
                   yticklabels=['Normal', 'Attack'])
        axes[1, 0].set_xlabel('Predicted', fontsize=12)
        axes[1, 0].set_ylabel('Actual', fontsize=12)
        axes[1, 0].set_title('Confusion Matrix', fontsize=14, fontweight='bold')
        
        # Add percentages as text
        for i in range(2):
            for j in range(2):
                pct = cm_normalized[i, j] * 100
                axes[1, 0].text(j + 0.5, i + 0.7, f'({pct:.1f}%)', 
                               ha='center', va='center', fontsize=10, color='gray')
        
        # 4. Threshold Analysis
        thresholds_list = np.linspace(0.1, 0.9, 50)
        metrics_at_thresholds = {
            'threshold': [],
            'precision': [],
            'recall': [],
            'f1': []
        }
        
        for t in thresholds_list:
            y_pred_t = (y_proba >= t).astype(int)
            metrics_at_thresholds['threshold'].append(t)
            metrics_at_thresholds['precision'].append(precision_score(y_true, y_pred_t, zero_division=0))
            metrics_at_thresholds['recall'].append(recall_score(y_true, y_pred_t, zero_division=0))
            metrics_at_thresholds['f1'].append(f1_score(y_true, y_pred_t, zero_division=0))
        
        axes[1, 1].plot(metrics_at_thresholds['threshold'], 
                       metrics_at_thresholds['precision'], 
                       'b-', label='Precision', lw=2)
        axes[1, 1].plot(metrics_at_thresholds['threshold'], 
                       metrics_at_thresholds['recall'], 
                       'g-', label='Recall', lw=2)
        axes[1, 1].plot(metrics_at_thresholds['threshold'], 
                       metrics_at_thresholds['f1'], 
                       'r-', label='F1', lw=2)
        axes[1, 1].axvline(x=self.threshold, color='purple', linestyle='--', 
                          label=f'Current threshold ({self.threshold:.2f})')
        axes[1, 1].set_xlabel('Threshold', fontsize=12)
        axes[1, 1].set_ylabel('Score', fontsize=12)
        axes[1, 1].set_title('Metrics vs Threshold', fontsize=14, fontweight='bold')
        axes[1, 1].legend(loc="center right", fontsize=10)
        axes[1, 1].grid(True, alpha=0.3)
        
        plt.tight_layout()
        plt.savefig(os.path.join(self.results_dir, 'evaluation_plots.png'), 
                   dpi=150, bbox_inches='tight')
        plt.close()
        
        logger.info(f"Evaluation plots saved to {self.results_dir}/evaluation_plots.png")
    
    def _save_results(self, results: Dict):
        """Save evaluation results to JSON."""
        results_path = os.path.join(self.results_dir, 'evaluation_results.json')
        
        # Convert numpy types for JSON serialization
        def convert(obj):
            if isinstance(obj, np.ndarray):
                return obj.tolist()
            if isinstance(obj, np.integer):
                return int(obj)
            if isinstance(obj, np.floating):
                return float(obj)
            return obj
        
        results_serializable = json.loads(
            json.dumps(results, default=convert)
        )
        
        with open(results_path, 'w') as f:
            json.dump(results_serializable, f, indent=2)
        
        logger.info(f"Results saved to {results_path}")
    
    def evaluate_from_file(self, data_path: str) -> Dict:
        """
        Load data from file and evaluate.
        
        Args:
            data_path: Path to evaluation data
            
        Returns:
            Evaluation results
        """
        # Load and prepare data
        df = self.data_processor.load_data(data_path)
        
        # Check if labels exist
        if 'class' not in df.columns:
            logger.error("Evaluation data must contain 'class' column")
            return {}
        
        # Feature engineering
        df = self.feature_engineer.engineer_features(df)
        
        # Prepare features
        X, y_binary, _ = self.data_processor.prepare_train_data(df)
        
        # Evaluate
        return self.evaluate(X, y_binary.values)
    
    def generate_evaluation_report(self, results: Dict) -> str:
        """
        Generate human-readable evaluation report.
        
        Args:
            results: Evaluation results dictionary
            
        Returns:
            Formatted report string
        """
        report = []
        report.append("=" * 60)
        report.append("NETWORK INTRUSION DETECTION - EVALUATION REPORT")
        report.append("=" * 60)
        
        report.append("\n## OVERALL PERFORMANCE")
        report.append(f"Accuracy: {results['accuracy']:.4f}")
        report.append(f"ROC-AUC: {results['roc_auc']:.4f}")
        report.append(f"Average Precision: {results['average_precision']:.4f}")
        
        report.append("\n## PRECISION vs RECALL TRADE-OFF")
        report.append(f"Precision: {results['precision']:.4f}")
        report.append(f"Recall: {results['recall']:.4f}")
        report.append(f"F1 Score: {results['f1']:.4f}")
        
        report.append("\n## SECURITY-CRITICAL METRICS")
        fnr = results['false_negative_rate']
        report.append(f"False Negative Rate: {fnr:.4f}")
        if fnr > 0.05:
            report.append("  ⚠️ WARNING: High FNR - Too many attacks being missed!")
        else:
            report.append("  ✅ Good: Low FNR - Most attacks are being detected")
        
        fpr = results['false_positive_rate']
        report.append(f"False Positive Rate: {fpr:.4f}")
        if fpr > 0.1:
            report.append("  ⚠️ WARNING: High FPR - Many false alarms")
        else:
            report.append("  ✅ Good: Acceptable FPR")
        
        report.append("\n## BUSINESS IMPACT ANALYSIS")
        cost = results['cost_analysis']
        report.append(f"Cost of Missed Attacks: ${cost['false_negative_cost']:,.2f}")
        report.append(f"Cost of False Alarms: ${cost['false_positive_cost']:,.2f}")
        report.append(f"Model Savings vs No Detection: ${cost['model_savings']:,.2f}")
        
        report_text = "\n".join(report)
        
        # Save report
        with open(os.path.join(self.results_dir, 'evaluation_report.txt'), 'w') as f:
            f.write(report_text)
        
        return report_text


def main():
    """Run evaluation on validation data."""
    import argparse
    
    parser = argparse.ArgumentParser(description='Evaluate Network Intrusion Detection Model')
    parser.add_argument('--data', type=str, default='data/Train_data.csv', help='Path to evaluation data')
    parser.add_argument('--models-dir', type=str, default='models', help='Directory with trained models')
    parser.add_argument('--results-dir', type=str, default='results', help='Directory to save results')
    
    args = parser.parse_args()
    
    # Initialize evaluator
    evaluator = ModelEvaluator(models_dir=args.models_dir, results_dir=args.results_dir)
    evaluator.load_models()
    
    # Evaluate
    results = evaluator.evaluate_from_file(args.data)
    
    # Generate report
    report = evaluator.generate_evaluation_report(results)
    print(report)


if __name__ == "__main__":
    main()
