"""
Advanced Dataset Validation Script for IDS/IPS Training Data
Validates CSV datasets for ML suitability (Bi-LSTM, Autoencoder, Classifiers)

Usage:
    python validate_dataset.py --input dataset.csv --output report.json
    
Or import and use:
    from validate_dataset import DatasetValidator
    validator = DatasetValidator('dataset.csv')
    report = validator.validate()
"""

import pandas as pd
import numpy as np
import json
import argparse
from pathlib import Path
from collections import Counter
from typing import Dict, List, Tuple, Optional
from datetime import datetime
import warnings
warnings.filterwarnings('ignore')


class DatasetValidator:
    """
    Comprehensive dataset validator for IDS/IPS ML training data.
    
    Validates:
    - Flow feature richness and variance
    - URL/URI diversity and entropy
    - HTTP method/host/user-agent variety
    - Class balance
    - IP/Port distribution
    - Overall ML suitability
    """
    
    def __init__(self, csv_path: str, label_column: str = 'Label'):
        """
        Initialize validator.
        
        Args:
            csv_path: Path to CSV dataset
            label_column: Name of label column (default: 'Label')
        """
        self.csv_path = Path(csv_path)
        self.label_column = label_column
        self.df: Optional[pd.DataFrame] = None
        self.report: Dict = {}
        
        # Column categories
        self.excluded_cols = [
            'method', 'host', 'uri', 'full_url', 'user_agent',
            'Src IP', 'Dst IP', 'Src Port', 'Dst Port',
            'src_ip', 'dst_ip', 'src_port', 'dst_port',
            'Label', 'label', 'timestamp', 'flow_id'
        ]
    
    
    def load_dataset(self) -> bool:
        """Load and validate CSV file."""
        try:
            print(f"Loading dataset: {self.csv_path}")
            self.df = pd.read_csv(self.csv_path)
            print(f"✓ Loaded {len(self.df):,} rows × {len(self.df.columns)} columns")
            return True
        except FileNotFoundError:
            print(f"✗ Error: File not found: {self.csv_path}")
            return False
        except Exception as e:
            print(f"✗ Error loading dataset: {e}")
            return False
    
    
    @staticmethod
    def calculate_entropy(values: List) -> float:
        """
        Calculate normalized Shannon entropy.
        
        Returns:
            Float between 0 (no diversity) and 1 (maximum diversity)
        """
        if len(values) == 0:
            return 0.0
        
        counts = np.array(list(Counter(values).values()))
        if len(counts) == 1:
            return 0.0
        
        probs = counts / counts.sum()
        H = -(probs * np.log2(probs + 1e-12)).sum()
        max_H = np.log2(len(counts))
        
        return float(H / max_H) if max_H > 0 else 0.0
    
    
    @staticmethod
    def score_to_percentage(score: float, min_val: float = 0.0, max_val: float = 1.0) -> float:
        """Convert score to 0-100 percentage."""
        normalized = (score - min_val) / (max_val - min_val) if max_val > min_val else 0
        return float(np.clip(normalized * 100, 0, 100))
    
    
    def validate_class_balance(self) -> Dict:
        """Validate class distribution."""
        metrics = {}
        
        if self.label_column not in self.df.columns:
            print(f"⚠ Warning: Label column '{self.label_column}' not found")
            metrics['score'] = 50.0
            metrics['status'] = 'unknown'
            return metrics
        
        labels = self.df[self.label_column]
        value_counts = labels.value_counts()
        
        benign = int((labels == 0).sum())
        malicious = int((labels == 1).sum())
        total = len(labels)
        
        if total == 0:
            metrics['score'] = 0.0
            metrics['status'] = 'empty'
            return metrics
        
        # Calculate imbalance ratio
        majority = max(benign, malicious)
        minority = min(benign, malicious)
        imbalance_ratio = minority / majority if majority > 0 else 0
        
        # Score: 100 for perfect balance (1:1), decreasing as imbalance grows
        # Accept up to 1:3 ratio as good, 1:10 as acceptable
        if imbalance_ratio >= 0.8:  # 1:1.25
            score = 100.0
            status = 'excellent'
        elif imbalance_ratio >= 0.5:  # 1:2
            score = 90.0
            status = 'good'
        elif imbalance_ratio >= 0.33:  # 1:3
            score = 70.0
            status = 'acceptable'
        elif imbalance_ratio >= 0.1:  # 1:10
            score = 50.0
            status = 'imbalanced'
        else:
            score = 30.0
            status = 'severely_imbalanced'
        
        metrics['score'] = score
        metrics['status'] = status
        metrics['benign_count'] = benign
        metrics['malicious_count'] = malicious
        metrics['benign_percentage'] = round(benign / total * 100, 2)
        metrics['malicious_percentage'] = round(malicious / total * 100, 2)
        metrics['imbalance_ratio'] = round(imbalance_ratio, 3)
        
        return metrics
    
    
    def validate_flow_features(self) -> Dict:
        """Validate flow feature quality."""
        metrics = {}
        
        # Identify flow features (numerical columns excluding metadata)
        flow_cols = [col for col in self.df.columns 
                    if col.lower() not in [c.lower() for c in self.excluded_cols]]
        
        numeric_flow_cols = self.df[flow_cols].select_dtypes(include=[np.number]).columns.tolist()
        
        metrics['total_features'] = len(flow_cols)
        metrics['numeric_features'] = len(numeric_flow_cols)
        
        if len(numeric_flow_cols) == 0:
            metrics['score'] = 0.0
            metrics['status'] = 'no_features'
            return metrics
        
        # Feature richness score (expect 30-100 features for good IDS)
        richness = len(numeric_flow_cols) / 50.0  # Normalize around 50 features
        metrics['richness_score'] = self.score_to_percentage(min(richness, 1.5), 0, 1.5)
        
        # Variance analysis
        variances = self.df[numeric_flow_cols].var()
        non_zero_variance = (variances > 1e-6).sum()
        variance_ratio = non_zero_variance / len(numeric_flow_cols)
        metrics['variance_score'] = self.score_to_percentage(variance_ratio)
        metrics['non_zero_variance_features'] = int(non_zero_variance)
        
        # Entropy analysis (discretize numerical features)
        entropy_scores = []
        for col in numeric_flow_cols[:20]:  # Sample first 20 for speed
            # Discretize into bins
            try:
                discretized = pd.qcut(self.df[col], q=10, duplicates='drop', labels=False)
                entropy_scores.append(self.calculate_entropy(discretized.tolist()))
            except:
                # If discretization fails, use raw values (rounded)
                rounded = self.df[col].round(3).astype(str).tolist()
                entropy_scores.append(self.calculate_entropy(rounded))
        
        avg_entropy = np.mean(entropy_scores) if entropy_scores else 0
        metrics['entropy_score'] = self.score_to_percentage(avg_entropy)
        
        # Overall flow feature score
        overall = (
            0.3 * metrics['richness_score'] +
            0.4 * metrics['variance_score'] +
            0.3 * metrics['entropy_score']
        )
        metrics['score'] = round(overall, 2)
        
        if metrics['score'] >= 80:
            metrics['status'] = 'excellent'
        elif metrics['score'] >= 60:
            metrics['status'] = 'good'
        elif metrics['score'] >= 40:
            metrics['status'] = 'acceptable'
        else:
            metrics['status'] = 'poor'
        
        return metrics
    
    
    def validate_url_features(self) -> Dict:
        """Validate URL/URI diversity and quality."""
        metrics = {}
        
        # URI entropy
        if 'uri' in self.df.columns:
            uris = self.df['uri'].astype(str).tolist()
            metrics['uri_entropy'] = self.score_to_percentage(self.calculate_entropy(uris))
            metrics['unique_uris'] = int(self.df['uri'].nunique())
            
            # URI length statistics
            uri_lengths = self.df['uri'].astype(str).apply(len)
            metrics['uri_length_mean'] = round(float(uri_lengths.mean()), 2)
            metrics['uri_length_std'] = round(float(uri_lengths.std()), 2)
            metrics['uri_length_max'] = int(uri_lengths.max())
            
            # Health score based on length diversity
            length_diversity = min(metrics['uri_length_std'] / 30.0, 1.5)
            metrics['uri_length_health'] = self.score_to_percentage(length_diversity, 0, 1.5)
        else:
            metrics['uri_entropy'] = 0.0
            metrics['uri_length_health'] = 0.0
            metrics['unique_uris'] = 0
        
        # Full URL diversity
        if 'full_url' in self.df.columns:
            unique_urls = self.df['full_url'].nunique()
            url_diversity = unique_urls / len(self.df)
            metrics['url_diversity'] = self.score_to_percentage(url_diversity)
            metrics['unique_urls'] = int(unique_urls)
        else:
            metrics['url_diversity'] = 0.0
            metrics['unique_urls'] = 0
        
        # HTTP method variety
        if 'method' in self.df.columns:
            unique_methods = self.df['method'].nunique()
            # Expect GET, POST, PUT, DELETE, PATCH, HEAD, OPTIONS (7 common methods)
            method_variety = min(unique_methods / 7.0, 1.0)
            metrics['method_variety'] = self.score_to_percentage(method_variety)
            metrics['unique_methods'] = int(unique_methods)
            metrics['method_distribution'] = self.df['method'].value_counts().to_dict()
        else:
            metrics['method_variety'] = 0.0
            metrics['unique_methods'] = 0
        
        # Host variety
        if 'host' in self.df.columns:
            unique_hosts = self.df['host'].nunique()
            host_diversity = unique_hosts / len(self.df)
            # Cap at 0.5 (50% unique hosts is excellent)
            metrics['host_variety'] = self.score_to_percentage(min(host_diversity, 0.5), 0, 0.5)
            metrics['unique_hosts'] = int(unique_hosts)
        else:
            metrics['host_variety'] = 0.0
            metrics['unique_hosts'] = 0
        
        # User-Agent variety
        if 'user_agent' in self.df.columns:
            unique_uas = self.df['user_agent'].nunique()
            ua_diversity = unique_uas / len(self.df)
            # Cap at 0.3 (30% unique UAs is excellent)
            metrics['user_agent_variety'] = self.score_to_percentage(min(ua_diversity, 0.3), 0, 0.3)
            metrics['unique_user_agents'] = int(unique_uas)
        else:
            metrics['user_agent_variety'] = 0.0
            metrics['unique_user_agents'] = 0
        
        # Overall URL feature score
        weights = {
            'uri_entropy': 0.3,
            'url_diversity': 0.2,
            'uri_length_health': 0.15,
            'method_variety': 0.15,
            'host_variety': 0.1,
            'user_agent_variety': 0.1
        }
        
        overall = sum(metrics.get(k, 0) * w for k, w in weights.items())
        metrics['score'] = round(overall, 2)
        
        if metrics['score'] >= 80:
            metrics['status'] = 'excellent'
        elif metrics['score'] >= 60:
            metrics['status'] = 'good'
        elif metrics['score'] >= 40:
            metrics['status'] = 'acceptable'
        else:
            metrics['status'] = 'poor'
        
        return metrics
    
    
    def validate_network_features(self) -> Dict:
        """Validate IP and port diversity."""
        metrics = {}
        
        # IP variety
        ip_columns = [c for c in self.df.columns 
                     if c.lower() in ['src ip', 'dst ip', 'src_ip', 'dst_ip', 'source_ip', 'dest_ip']]
        
        all_ips = []
        for col in ip_columns:
            all_ips.extend(self.df[col].astype(str).tolist())
        
        if all_ips:
            unique_ips = len(set(all_ips))
            ip_diversity = unique_ips / len(self.df)
            # Cap at 1.0 (100% unique IPs per row is excellent)
            metrics['ip_variety'] = self.score_to_percentage(min(ip_diversity, 1.0))
            metrics['unique_ips'] = unique_ips
        else:
            metrics['ip_variety'] = 0.0
            metrics['unique_ips'] = 0
        
        # Port variety
        port_columns = [c for c in self.df.columns 
                       if c.lower() in ['src port', 'dst port', 'src_port', 'dst_port', 'source_port', 'dest_port']]
        
        all_ports = []
        for col in port_columns:
            all_ports.extend(self.df[col].astype(str).tolist())
        
        if all_ports:
            unique_ports = len(set(all_ports))
            # Compare against total possible ports (65535)
            port_diversity = unique_ports / 1000  # Expect ~1000 unique ports
            metrics['port_variety'] = self.score_to_percentage(min(port_diversity, 1.0))
            metrics['unique_ports'] = unique_ports
        else:
            metrics['port_variety'] = 0.0
            metrics['unique_ports'] = 0
        
        # Overall network feature score
        overall = (
            0.6 * metrics['ip_variety'] +
            0.4 * metrics['port_variety']
        )
        metrics['score'] = round(overall, 2)
        
        if metrics['score'] >= 70:
            metrics['status'] = 'good'
        elif metrics['score'] >= 50:
            metrics['status'] = 'acceptable'
        else:
            metrics['status'] = 'limited'
        
        return metrics
    
    
    def calculate_ml_suitability(self) -> Dict:
        """Calculate overall ML model suitability scores."""
        suitability = {}
        
        # Bi-LSTM suitability (needs URL diversity)
        bilstm_score = (
            0.4 * self.report['url_features']['uri_entropy'] +
            0.3 * self.report['url_features']['url_diversity'] +
            0.2 * self.report['url_features']['uri_length_health'] +
            0.1 * self.report['class_balance']['score']
        )
        suitability['bilstm'] = round(bilstm_score, 2)
        
        # Autoencoder suitability (needs flow feature variance)
        autoencoder_score = (
            0.5 * self.report['flow_features']['variance_score'] +
            0.3 * self.report['flow_features']['entropy_score'] +
            0.2 * self.report['flow_features']['richness_score']
        )
        suitability['autoencoder'] = round(autoencoder_score, 2)
        
        # Random Forest / Classifier suitability
        classifier_score = (
            0.4 * self.report['flow_features']['score'] +
            0.3 * self.report['class_balance']['score'] +
            0.3 * self.report['url_features']['score']
        )
        suitability['classifier'] = round(classifier_score, 2)
        
        # Overall ML suitability
        overall = (
            0.35 * self.report['flow_features']['score'] +
            0.30 * self.report['url_features']['score'] +
            0.20 * self.report['class_balance']['score'] +
            0.15 * self.report['network_features']['score']
        )
        suitability['overall'] = round(overall, 2)
        
        return suitability
    
    
    def validate(self) -> Dict:
        """Run complete validation."""
        print("\n" + "=" * 80)
        print("DATASET VALIDATION REPORT")
        print("=" * 80 + "\n")
        
        if not self.load_dataset():
            return {}
        
        # Run all validations
        print("\n[1/4] Validating class balance...")
        self.report['class_balance'] = self.validate_class_balance()
        
        print("[2/4] Validating flow features...")
        self.report['flow_features'] = self.validate_flow_features()
        
        print("[3/4] Validating URL features...")
        self.report['url_features'] = self.validate_url_features()
        
        print("[4/4] Validating network features...")
        self.report['network_features'] = self.validate_network_features()
        
        # Calculate ML suitability
        print("\nCalculating ML model suitability scores...")
        self.report['ml_suitability'] = self.calculate_ml_suitability()
        
        # Add metadata
        self.report['metadata'] = {
            'dataset_path': str(self.csv_path),
            'num_rows': len(self.df),
            'num_columns': len(self.df.columns),
            'validation_timestamp': datetime.now().isoformat()
        }
        
        # Print summary
        self.print_summary()
        
        return self.report
    
    
    def print_summary(self):
        """Print human-readable validation summary."""
        print("\n" + "=" * 80)
        print("VALIDATION SUMMARY")
        print("=" * 80 + "\n")
        
        # Dataset overview
        meta = self.report['metadata']
        print(f"Dataset: {meta['dataset_path']}")
        print(f"Size: {meta['num_rows']:,} rows × {meta['num_columns']} columns")
        print(f"Validated: {meta['validation_timestamp']}\n")
        
        # Class balance
        cb = self.report['class_balance']
        print(f"CLASS BALANCE: {cb['score']:.1f}/100 [{cb['status'].upper()}]")
        if 'benign_count' in cb:
            print(f"  • Benign: {cb['benign_count']:,} ({cb['benign_percentage']:.1f}%)")
            print(f"  • Malicious: {cb['malicious_count']:,} ({cb['malicious_percentage']:.1f}%)")
            print(f"  • Imbalance ratio: 1:{1/cb['imbalance_ratio']:.1f}\n" if cb['imbalance_ratio'] > 0 else "\n")
        
        # Flow features
        ff = self.report['flow_features']
        print(f"FLOW FEATURES: {ff['score']:.1f}/100 [{ff['status'].upper()}]")
        print(f"  • Total features: {ff['total_features']}")
        print(f"  • Numeric features: {ff['numeric_features']}")
        if 'non_zero_variance_features' in ff:
            print(f"  • Features with variance: {ff['non_zero_variance_features']}")
        print(f"  • Richness: {ff['richness_score']:.1f}/100")
        print(f"  • Variance: {ff['variance_score']:.1f}/100")
        print(f"  • Entropy: {ff['entropy_score']:.1f}/100\n")
        
        # URL features
        uf = self.report['url_features']
        print(f"URL FEATURES: {uf['score']:.1f}/100 [{uf['status'].upper()}]")
        if uf.get('unique_uris', 0) > 0:
            print(f"  • Unique URIs: {uf['unique_uris']:,}")
            print(f"  • URI entropy: {uf['uri_entropy']:.1f}/100")
            print(f"  • URI length diversity: {uf['uri_length_health']:.1f}/100")
        if uf.get('unique_urls', 0) > 0:
            print(f"  • Unique URLs: {uf['unique_urls']:,}")
        if uf.get('unique_methods', 0) > 0:
            print(f"  • HTTP methods: {uf['unique_methods']}")
        if uf.get('unique_hosts', 0) > 0:
            print(f"  • Unique hosts: {uf['unique_hosts']:,}\n")
        
        # Network features
        nf = self.report['network_features']
        print(f"NETWORK FEATURES: {nf['score']:.1f}/100 [{nf['status'].upper()}]")
        print(f"  • Unique IPs: {nf.get('unique_ips', 0):,}")
        print(f"  • Unique ports: {nf.get('unique_ports', 0):,}\n")
        
        # ML suitability
        ml = self.report['ml_suitability']
        print("=" * 80)
        print("ML MODEL SUITABILITY SCORES")
        print("=" * 80 + "\n")
        print(f"Overall ML Suitability:     {ml['overall']:.1f}/100")
        print(f"  • Bi-LSTM suitability:    {ml['bilstm']:.1f}/100")
        print(f"  • Autoencoder suitability: {ml['autoencoder']:.1f}/100")
        print(f"  • Classifier suitability:  {ml['classifier']:.1f}/100\n")
        
        # Interpretation
        print("=" * 80)
        print("INTERPRETATION & RECOMMENDATIONS")
        print("=" * 80 + "\n")
        
        if ml['overall'] >= 80:
            print("✅ EXCELLENT: Dataset is highly suitable for ML training.")
        elif ml['overall'] >= 60:
            print("✅ GOOD: Dataset is suitable for ML training with minor improvements.")
        elif ml['overall'] >= 40:
            print("⚠️  ACCEPTABLE: Dataset can be used but has notable limitations.")
        else:
            print("❌ POOR: Dataset needs significant improvements for ML training.")
        
        print()
        
        # Specific recommendations
        if cb['score'] < 50:
            print("⚠️  Class imbalance detected. Consider:")
            print("   - Using class weights during training")
            print("   - Applying SMOTE or undersampling")
            print("   - Collecting more minority class samples")
        
        if uf['uri_entropy'] < 40:
            print("⚠️  Low URL entropy. Dataset may have:")
            print("   - Repetitive URL patterns")
            print("   - Limited attack variety")
            print("   - Consider collecting more diverse samples")
        
        if ff['variance_score'] < 40:
            print("⚠️  Low flow feature variance. This may indicate:")
            print("   - Features are too uniform")
            print("   - Possible data collection issues")
            print("   - Limited traffic diversity")
        
        if ml['bilstm'] < 50:
            print("⚠️  Low Bi-LSTM suitability due to limited URL diversity")
        
        if ml['autoencoder'] < 50:
            print("⚠️  Low Autoencoder suitability due to limited flow feature variance")
        
        print("\n" + "=" * 80 + "\n")
    
    
    def save_report(self, output_path: str):
        """Save validation report to JSON."""
        output_path = Path(output_path)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        
        with open(output_path, 'w') as f:
            json.dump(self.report, f, indent=2)
        
        print(f"✓ Report saved to: {output_path}")


def main():
    """Command-line interface."""
    parser = argparse.ArgumentParser(
        description='Validate IDS/IPS dataset for ML training suitability'
    )
    parser.add_argument(
        '--input', '-i',
        required=True,
        help='Path to input CSV file'
    )
    parser.add_argument(
        '--output', '-o',
        default='validation_report.json',
        help='Path to output JSON report (default: validation_report.json)'
    )
    parser.add_argument(
        '--label-column',
        default='Label',
        help='Name of label column (default: Label)'
    )
    
    args = parser.parse_args()
    
    # Run validation
    validator = DatasetValidator(args.input, label_column=args.label_column)
    report = validator.validate()
    
    # Save report
    if report:
        validator.save_report(args.output)


if __name__ == "__main__":
    main()