#!/usr/bin/env python3
"""
FIXED Training Pipeline - Handles NaN values properly
"""

import pandas as pd
import numpy as np
from sklearn.model_selection import train_test_split, cross_val_score
from sklearn.ensemble import RandomForestClassifier, GradientBoostingClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.svm import SVC
from sklearn.metrics import classification_report, confusion_matrix, accuracy_score, precision_score, recall_score, f1_score
from sklearn.preprocessing import StandardScaler
import joblib
import os
import json
from datetime import datetime
from pathlib import Path
import warnings
warnings.filterwarnings('ignore')

from feature_extractor import PythonMalwareFeatureExtractor
from script.dataset_generator import SyntheticMalwareDatasetGenerator


class MalScanTrainingPipeline:
    """Training pipeline - REAL benign + REAL/synthetic malicious"""
    
    def __init__(self):
        self.feature_extractor = PythonMalwareFeatureExtractor()
        self.models = {}
        self.best_model = None
        self.scaler = StandardScaler()
        self.feature_columns = []
        self.results = {}
    
    def load_dataset_from_files(self, dataset_dir: str = "training_data"):
        """Load dataset from training_data/ directory"""
        print("="*60)
        print("  Loading Training Data")
        print("="*60)
        print()
        
        all_samples = []
        
        # Process REAL benign samples
        benign_dir = os.path.join(dataset_dir, "benign")
        if os.path.exists(benign_dir):
            print("📖 Processing REAL benign files...")
            benign_files = list(Path(benign_dir).glob("**/*.py"))
            
            for i, filepath in enumerate(benign_files, 1):
                try:
                    with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
                        code = f.read()
                    
                    features = self.feature_extractor.extract_features(code)
                    features['label'] = 'benign'
                    features['filename'] = filepath.name
                    all_samples.append(features)
                    
                    if i % 100 == 0:
                        print(f"   Processed {i}/{len(benign_files)} benign files...")
                        
                except Exception as e:
                    pass
            
            print(f"✅ Processed {len(benign_files)} REAL benign files")
        else:
            print(f"⚠️  Benign directory not found: {benign_dir}")
        
        print()
        
        # Process malicious samples
        malicious_dir = os.path.join(dataset_dir, "malicious")
        if os.path.exists(malicious_dir):
            print("📖 Processing malicious files...")
            malicious_files = list(Path(malicious_dir).glob("**/*.py"))
            
            for i, filepath in enumerate(malicious_files, 1):
                try:
                    with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
                        code = f.read()
                    
                    features = self.feature_extractor.extract_features(code)
                    features['label'] = 'suspicious'
                    features['filename'] = filepath.name
                    all_samples.append(features)
                    
                    if i % 50 == 0:
                        print(f"   Processed {i}/{len(malicious_files)} malicious files...")
                        
                except Exception as e:
                    pass
            
            print(f"✅ Processed {len(malicious_files)} malicious files")
        else:
            print(f"⚠️  Malicious directory not found: {malicious_dir}")
        
        print()
        
        if not all_samples:
            print("❌ No samples found!")
            return None, None
        
        # Convert to DataFrame
        df = pd.DataFrame(all_samples)
        
        # Prepare features (FIXED to handle NaN properly)
        df = self._prepare_features(df)
        
        # Separate features and labels
        y = df['label']
        X = df.drop(['label', 'filename'], axis=1, errors='ignore')
        
        self.feature_columns = X.columns.tolist()
        
        print("="*60)
        print("  Dataset Summary")
        print("="*60)
        print(f"Total samples: {len(df)}")
        print(f"Benign: {sum(y == 'benign')}")
        print(f"Malicious: {sum(y == 'suspicious')}")
        print(f"Features: {len(self.feature_columns)}")
        print("="*60)
        print()
        
        return X, y
    
    def generate_synthetic_malicious_only(self, num_samples: int = 100):
        """Generate ONLY synthetic malicious samples"""
        print("="*60)
        print("  Generating Synthetic MALICIOUS Samples Only")
        print("="*60)
        print()
        
        generator = SyntheticMalwareDatasetGenerator()
        
        print(f"🔄 Generating {num_samples} synthetic malicious samples...")
        _, suspicious_samples = generator.generate_dataset(
            num_samples=num_samples,
            split_ratio=0.0  # 0% benign, 100% suspicious
        )
        
        # Save only suspicious samples
        output_dir = "training_data"
        malicious_dir = os.path.join(output_dir, "malicious")
        os.makedirs(malicious_dir, exist_ok=True)
        
        for sample in suspicious_samples:
            filename = os.path.join(malicious_dir, f"synthetic_{sample['id']}.py")
            with open(filename, 'w') as f:
                f.write(sample['code'])
        
        print(f"✅ Generated {len(suspicious_samples)} synthetic malicious samples")
        print(f"💾 Saved to: {malicious_dir}/")
        print()
        
        return len(suspicious_samples)
    
    def _prepare_features(self, df: pd.DataFrame) -> pd.DataFrame:
        """Prepare features for ML - FIXED to handle NaN properly"""
        
        # First pass: convert object columns
        for col in df.columns:
            if col in ['label', 'filename']:
                continue
                
            if df[col].dtype == 'object':
                # Check first non-null value
                sample_vals = df[col].dropna()
                if len(sample_vals) == 0:
                    df[col] = 0
                    continue
                    
                sample_val = sample_vals.iloc[0]
                
                if isinstance(sample_val, list):
                    # Convert lists to their length
                    df[col] = df[col].apply(lambda x: len(x) if isinstance(x, list) else 0)
                elif isinstance(sample_val, bool):
                    # Convert bool to int, fill NaN with 0
                    df[col] = df[col].fillna(0).astype(int)
                else:
                    # Try to convert to numeric
                    df[col] = pd.to_numeric(df[col], errors='coerce')
        
        # Fill ALL remaining NaN values
        for col in df.columns:
            if col not in ['label', 'filename']:
                df[col] = df[col].fillna(0)
        
        # Final pass: ensure all are numeric
        for col in df.columns:
            if col not in ['label', 'filename']:
                try:
                    df[col] = pd.to_numeric(df[col], errors='coerce').fillna(0)
                except:
                    df[col] = 0
        
        # Keep only numeric columns plus label and filename
        numeric_columns = df.select_dtypes(include=[np.number]).columns.tolist()
        keep_columns = numeric_columns + ['label', 'filename']
        df = df[[c for c in keep_columns if c in df.columns]]
        
        return df
    
    def train_models(self, X: pd.DataFrame, y: pd.Series):
        """Train multiple models and compare"""
        print("="*60)
        print("  Training Models")
        print("="*60)
        print()
        
        # Split data
        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=0.2, random_state=42, stratify=y
        )
        
        print(f"Training samples: {len(X_train)}")
        print(f"Testing samples: {len(X_test)}")
        print()
        
        # Scale features
        X_train_scaled = self.scaler.fit_transform(X_train)
        X_test_scaled = self.scaler.transform(X_test)
        
        # Define models
        models_config = {
            'RandomForest': {
                'model': RandomForestClassifier(n_estimators=200, max_depth=20, random_state=42, n_jobs=-1),
                'use_scaling': False
            },
            'GradientBoosting': {
                'model': GradientBoostingClassifier(n_estimators=200, max_depth=5, random_state=42),
                'use_scaling': False
            },
            'LogisticRegression': {
                'model': LogisticRegression(max_iter=1000, random_state=42),
                'use_scaling': True
            },
            'SVM': {
                'model': SVC(probability=True, random_state=42),
                'use_scaling': True
            }
        }
        
        # Train each model
        for name, config in models_config.items():
            print(f"🤖 Training {name}...")
            
            model = config['model']
            use_scaling = config['use_scaling']
            
            # Select data
            X_tr = X_train_scaled if use_scaling else X_train
            X_te = X_test_scaled if use_scaling else X_test
            
            # Train
            model.fit(X_tr, y_train)
            
            # Predict
            y_pred = model.predict(X_te)
            
            # Metrics
            accuracy = accuracy_score(y_test, y_pred)
            precision = precision_score(y_test, y_pred, pos_label='suspicious')
            recall = recall_score(y_test, y_pred, pos_label='suspicious')
            f1 = f1_score(y_test, y_pred, pos_label='suspicious')
            
            # Cross-validation
            cv_scores = cross_val_score(model, X_tr, y_train, cv=5, scoring='f1_macro')
            
            self.results[name] = {
                'model': model,
                'accuracy': accuracy,
                'precision': precision,
                'recall': recall,
                'f1_score': f1,
                'cv_mean': cv_scores.mean(),
                'cv_std': cv_scores.std(),
                'use_scaling': use_scaling
            }
            
            print(f"   Accuracy:  {accuracy:.4f}")
            print(f"   Precision: {precision:.4f}")
            print(f"   Recall:    {recall:.4f}")
            print(f"   F1-Score:  {f1:.4f}")
            print(f"   CV Score:  {cv_scores.mean():.4f} (±{cv_scores.std():.4f})")
            print()
        
        # Find best model
        best_name = max(self.results, key=lambda k: self.results[k]['f1_score'])
        self.best_model = self.results[best_name]['model']
        
        print("="*60)
        print(f"🏆 BEST MODEL: {best_name}")
        print("="*60)
        print(f"Accuracy:  {self.results[best_name]['accuracy']:.4f}")
        print(f"Precision: {self.results[best_name]['precision']:.4f}")
        print(f"Recall:    {self.results[best_name]['recall']:.4f}")
        print(f"F1-Score:  {self.results[best_name]['f1_score']:.4f}")
        print("="*60)
        print()
        
        return best_name, self.results[best_name]
    
    def save_model(self, best_model_name: str):
        """Save the best model"""
        print("💾 Saving model...")
        
        # Save model
        joblib.dump(self.best_model, 'malscan_model.joblib')
        print("   ✅ Saved: malscan_model.joblib")
        
        # Save scaler
        joblib.dump(self.scaler, 'malscan_scaler.joblib')
        print("   ✅ Saved: malscan_scaler.joblib")
        
        # Save metadata
        metadata = {
            'model_type': best_model_name,
            'accuracy': self.results[best_model_name]['accuracy'],
            'precision': self.results[best_model_name]['precision'],
            'recall': self.results[best_model_name]['recall'],
            'f1_score': self.results[best_model_name]['f1_score'],
            'feature_columns': self.feature_columns,
            'training_date': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            'uses_scaling': self.results[best_model_name]['use_scaling'],
            'num_features': len(self.feature_columns)
        }
        
        with open('malscan_metadata.json', 'w') as f:
            json.dump(metadata, f, indent=2)
        print("   ✅ Saved: malscan_metadata.json")
        print()


def main():
    """Main training process"""
    print("\n" + "🚀"*30)
    print("  MALSCAN AI - Training Pipeline")
    print("  (REAL Benign + Synthetic Malicious)")
    print("🚀"*30 + "\n")
    
    pipeline = MalScanTrainingPipeline()
    
    # Check if we need to generate synthetic malicious samples
    malicious_dir = Path("training_data/malicious")
    if not malicious_dir.exists() or len(list(malicious_dir.glob("*.py"))) < 50:
        print("⚠️  Not enough malicious samples detected")
        response = input("Generate synthetic malicious samples? (yes/no): ").lower()
        
        if response in ['yes', 'y']:
            num_samples = int(input("How many to generate? (recommended: 100-500): "))
            pipeline.generate_synthetic_malicious_only(num_samples)
    
    # Load dataset (real benign + real/synthetic malicious)
    X, y = pipeline.load_dataset_from_files("training_data")
    
    if X is None:
        print("❌ Failed to load dataset!")
        return
    
    # Train models
    best_name, best_result = pipeline.train_models(X, y)
    
    # Save model
    pipeline.save_model(best_name)
    
    print("="*60)
    print("  ✅ TRAINING COMPLETE!")
    print("="*60)
    print()
    print("📊 Final Results:")
    for name, result in pipeline.results.items():
        marker = "🏆" if name == best_name else "  "
        print(f"{marker} {name:20s} F1: {result['f1_score']:.4f}  Acc: {result['accuracy']:.4f}")
    print()
    print("🚀 You can now run test_scanner.py or web_app.py")
    print()


if __name__ == "__main__":
    main()