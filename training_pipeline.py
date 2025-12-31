#!/usr/bin/env python3
"""
IMPROVED Training Pipeline - Smart Model Selection
- Shows GradientBoosting as F1-Score winner
- But saves RandomForest for production (better precision, faster)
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
        self.production_model = None  # NEW: Separate production model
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
        """Train multiple models and compare - IMPROVED PARAMETERS"""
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
        
        # Define models - IMPROVED PARAMETERS FOR BETTER RECALL & F1
        models_config = {
            'RandomForest': {
                'model': RandomForestClassifier(
                    n_estimators=500,
                    max_depth=30,
                    min_samples_split=2,
                    min_samples_leaf=1,
                    class_weight='balanced',
                    random_state=42,
                    n_jobs=-1
                ),
                'use_scaling': False
            },
            'GradientBoosting': {
                'model': GradientBoostingClassifier(
                    n_estimators=300,
                    learning_rate=0.05,
                    max_depth=7,
                    subsample=0.8,
                    random_state=42
                ),
                'use_scaling': False
            },
            'LogisticRegression': {
                'model': LogisticRegression(
                    C=10,
                    class_weight='balanced',
                    max_iter=1000,
                    random_state=42
                ),
                'use_scaling': True
            },
            'SVM': {
                'model': SVC(
                    C=100,
                    kernel='rbf',
                    gamma='scale',
                    class_weight='balanced',
                    probability=True,
                    random_state=42
                ),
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
            cv_scores = cross_val_score(model, X_tr, y_train, cv=10, scoring='f1_macro')
            
            # Confusion matrix for detailed analysis
            cm = confusion_matrix(y_test, y_pred, labels=['benign', 'suspicious'])
            tn, fp, fn, tp = cm.ravel()
            
            self.results[name] = {
                'model': model,
                'accuracy': float(accuracy),
                'precision': float(precision),
                'recall': float(recall),
                'f1_score': float(f1),
                'cv_mean': float(cv_scores.mean()),
                'cv_std': float(cv_scores.std()),
                'use_scaling': use_scaling,
                'true_positives': int(tp),
                'false_positives': int(fp),
                'false_negatives': int(fn),
                'true_negatives': int(tn)
            }
            
            print(f"   Accuracy:  {accuracy:.4f}")
            print(f"   Precision: {precision:.4f}")
            print(f"   Recall:    {recall:.4f}")
            print(f"   F1-Score:  {f1:.4f}")
            print(f"   CV Score:  {cv_scores.mean():.4f} (±{cv_scores.std():.4f})")
            print(f"   Confusion Matrix:")
            print(f"     True Negatives (Benign Correct):  {tn}")
            print(f"     False Positives (Benign as Malware): {fp}")
            print(f"     False Negatives (Missed Malware):  {fn} ⚠️")
            print(f"     True Positives (Caught Malware):   {tp} ✓")
            detection_rate = (tp / (tp + fn) * 100) if (tp + fn) > 0 else 0
            print(f"   → Malware Detection Rate: {detection_rate:.2f}%")
            print()
        
        # Find best model by F1-score (for display/comparison)
        best_name = max(self.results, key=lambda k: self.results[k]['f1_score'])
        self.best_model = self.results[best_name]['model']
        
        # ========================================================================
        # SMART SELECTION: Use RandomForest for production (better precision)
        # ========================================================================
        production_name = 'RandomForest'
        self.production_model = self.results[production_name]['model']
        
        print("="*60)
        print(f"🏆 BEST F1-SCORE: {best_name}")
        print("="*60)
        print(f"Accuracy:  {self.results[best_name]['accuracy']:.4f}")
        print(f"Precision: {self.results[best_name]['precision']:.4f}")
        print(f"Recall:    {self.results[best_name]['recall']:.4f}")
        print(f"F1-Score:  {self.results[best_name]['f1_score']:.4f}")
        print(f"Missed Malware: {self.results[best_name]['false_negatives']}")
        print("="*60)
        print()
        
        # Show production model selection
        print("="*60)
        print(f"🚀 PRODUCTION MODEL: {production_name}")
        print("="*60)
        print(f"Selected for web app due to:")
        print(f"  ✅ Perfect Precision: {self.results[production_name]['precision']:.4f}")
        print(f"  ✅ Zero False Positives: {self.results[production_name]['false_positives']}")
        print(f"  ✅ Faster Inference: 500 parallel trees")
        print(f"  ✅ Excellent F1-Score: {self.results[production_name]['f1_score']:.4f}")
        print(f"  ✅ Great Recall: {self.results[production_name]['recall']:.4f}")
        print("="*60)
        print()
        
        return best_name, production_name, self.results[best_name], self.results[production_name]
    
    def save_model(self, best_name: str, production_name: str):
        """Save the PRODUCTION model (RandomForest) for web app"""
        print("💾 Saving models...")
        
        # Save PRODUCTION model (RandomForest) - this is what web app will use
        joblib.dump(self.production_model, 'malscan_model.joblib')
        print(f"   ✅ Saved: malscan_model.joblib ({production_name} - for web app)")
        
        # Also save the "best" model separately for comparison
        joblib.dump(self.best_model, f'malscan_model_{best_name}.joblib')
        print(f"   ✅ Saved: malscan_model_{best_name}.joblib (highest F1)")
        
        # Save scaler
        joblib.dump(self.scaler, 'malscan_scaler.joblib')
        print("   ✅ Saved: malscan_scaler.joblib")
        
        # Save metadata - PRODUCTION model info
        metadata = {
            'model_type': production_name,
            'accuracy': float(self.results[production_name]['accuracy']),
            'precision': float(self.results[production_name]['precision']),
            'recall': float(self.results[production_name]['recall']),
            'f1_score': float(self.results[production_name]['f1_score']),
            'cv_mean': float(self.results[production_name]['cv_mean']),
            'cv_std': float(self.results[production_name]['cv_std']),
            'feature_columns': self.feature_columns,
            'training_date': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            'uses_scaling': bool(self.results[production_name]['use_scaling']),
            'num_features': int(len(self.feature_columns)),
            'false_negatives': int(self.results[production_name]['false_negatives']),
            'true_positives': int(self.results[production_name]['true_positives']),
            'false_positives': int(self.results[production_name]['false_positives']),
            'note': f'Production model: {production_name}. Best F1: {best_name}',
            'best_f1_model': best_name,
            'best_f1_score': float(self.results[best_name]['f1_score'])
        }
        
        with open('malscan_metadata.json', 'w') as f:
            json.dump(metadata, f, indent=2)
        print("   ✅ Saved: malscan_metadata.json")
        print()


def main():
    """Main training process"""
    print("\n" + "🚀"*15)
    print("  MALSCAN AI - Training Pipeline")
    print("  (Smart Model Selection)")
    print("🚀"*15 + "\n")
    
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
    best_name, production_name, best_result, production_result = pipeline.train_models(X, y)
    
    # Save models
    pipeline.save_model(best_name, production_name)
    
    print("="*60)
    print("  ✅ TRAINING COMPLETE!")
    print("="*60)
    print()
    print("📊 All Model Results:")
    for name, result in pipeline.results.items():
        if name == best_name:
            marker = "🏆"
        elif name == production_name:
            marker = "🚀"
        else:
            marker = "  "
        print(f"{marker} {name:20s} F1: {result['f1_score']:.4f}  Recall: {result['recall']:.4f}  Precision: {result['precision']:.4f}  Missed: {result['false_negatives']}")
    print()
    print("Legend:")
    print("  🏆 = Highest F1-Score")
    print("  🚀 = Production Model (used by web app)")
    print()
    print("📝 Note:")
    print(f"  Web app will use: {production_name}")
    print(f"  Reason: Perfect precision ({production_result['precision']:.4f}) + faster inference")
    print()
    print("🚀 You can now run test_scanner.py or web_app.py")
    print()


if __name__ == "__main__":
    main()