import ast
import re
import math
import base64
from collections import Counter
from typing import Dict, Any

class PythonMalwareFeatureExtractor:
    """
    CONTEXT-AWARE feature extraction
    Reduces false positives by understanding code context
    """
    
    def __init__(self):
        # TRULY DANGEROUS (always suspicious)
        self.truly_dangerous = {
            'exec', 'eval', 'compile', '__import__'
        }
        
        # CONTEXTUAL (depends on usage)
        self.contextual_imports = {
            'os', 'subprocess', 'socket', 'requests', 'urllib',
            'base64', 'pickle', 'marshal', 'ctypes'
        }
        
        # SAFE (never suspicious)
        self.safe_imports = {
            'sys', 'json', 'datetime', 'time', 'math', 'random',
            'collections', 'pathlib', 'argparse', 'logging',
            're', 'string', 'itertools', 'functools', 'typing',
            'pandas', 'numpy', 'matplotlib', 'seaborn', 'scipy',
            'sklearn', 'tensorflow', 'torch', 'flask', 'django',
            'fastapi', 'sqlalchemy', 'pytest', 'unittest'
        }
    
    def extract_features(self, source_code: str) -> Dict[str, Any]:
        """Extract context-aware features"""
        features = {}
        
        try:
            tree = ast.parse(source_code)
            
            # Basic metrics
            features.update(self._extract_basic_metrics(source_code))
            
            # IMPROVED: Context-aware import analysis
            features.update(self._context_aware_imports(tree, source_code))
            
            # IMPROVED: Function analysis with context
            features.update(self._context_aware_functions(tree, source_code))
            
            # String analysis
            features.update(self._analyze_strings(tree))
            
            # Control flow
            features.update(self._analyze_control_flow(tree))
            
            # Entropy
            features.update(self._calculate_entropy(source_code))
            
            # IMPROVED: Pattern detection
            features.update(self._improved_pattern_detection(source_code, tree))
            
            # RISK SCORING (NEW)
            features.update(self._calculate_risk_score(features, source_code))
            
        except SyntaxError:
            features['syntax_error'] = True
            features['risk_score'] = 0.8  # Syntax errors are suspicious
        
        return features
    
    def _extract_basic_metrics(self, source_code: str) -> Dict[str, Any]:
        """Basic code metrics"""
        lines = source_code.split('\n')
        non_empty = [l for l in lines if l.strip()]
        comments = [l for l in lines if l.strip().startswith('#')]
        
        return {
            'total_lines': len(lines),
            'non_empty_lines': len(non_empty),
            'comment_lines': len(comments),
            'avg_line_length': sum(len(l) for l in lines) / len(lines) if lines else 0,
        }
    
    def _context_aware_imports(self, tree: ast.AST, source_code: str) -> Dict[str, Any]:
        """
        IMPROVED: Context-aware import analysis
        Considers WHY imports are used, not just that they exist
        """
        imports = set()
        
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for name in node.names:
                    imports.add(name.name.split('.')[0])
            elif isinstance(node, ast.ImportFrom):
                if node.module:
                    imports.add(node.module.split('.')[0])
        
        # Categorize imports
        truly_dangerous_count = len(imports.intersection(self.truly_dangerous))
        contextual_count = len(imports.intersection(self.contextual_imports))
        safe_count = len(imports.intersection(self.safe_imports))
        
        # Calculate legitimacy ratio
        total = len(imports)
        if total == 0:
            legitimacy_ratio = 1.0
        else:
            legitimacy_ratio = safe_count / total
        
        return {
            'total_imports': total,
            'truly_dangerous_imports': truly_dangerous_count,
            'contextual_imports': contextual_count,
            'safe_imports': safe_count,
            'legitimacy_ratio': legitimacy_ratio,
            'has_os': 'os' in imports,
            'has_subprocess': 'subprocess' in imports,
            'has_socket': 'socket' in imports,
            'has_base64': 'base64' in imports,
            'has_requests': 'requests' in imports,
        }
    
    def _context_aware_functions(self, tree: ast.AST, source_code: str) -> Dict[str, Any]:
        """
        IMPROVED: Analyze function calls with context
        shell=True is more suspicious than just subprocess
        """
        dangerous_calls = []
        
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                func_name = self._get_function_name(node)
                
                # Check for truly dangerous calls
                if func_name in self.truly_dangerous:
                    dangerous_calls.append(func_name)
        
        # Check for subprocess with shell=True (MORE suspicious)
        shell_true_count = len(re.findall(r'subprocess\.(run|call|Popen)\([^)]*shell\s*=\s*True', source_code))
        
        # Check for encode/decode patterns (LESS suspicious if alone)
        encoding_count = len(re.findall(r'\.(encode|decode)\(', source_code))
        
        return {
            'dangerous_function_calls': len(dangerous_calls),
            'has_exec': 'exec' in dangerous_calls,
            'has_eval': 'eval' in dangerous_calls,
            'subprocess_shell_true': shell_true_count,
            'encoding_operations': encoding_count,
        }
    
    def _analyze_strings(self, tree: ast.AST) -> Dict[str, Any]:
        """Analyze strings for obfuscation"""
        strings = []
        
        for node in ast.walk(tree):
            if isinstance(node, ast.Str):
                strings.append(node.s)
            elif isinstance(node, ast.Constant) and isinstance(node.value, str):
                strings.append(node.value)
        
        # Count base64-like strings
        base64_count = 0
        for s in strings:
            if len(s) > 20 and re.match(r'^[A-Za-z0-9+/]+=*$', s):
                try:
                    base64.b64decode(s)
                    base64_count += 1
                except:
                    pass
        
        # High entropy strings
        high_entropy = len([s for s in strings if len(s) > 10 and self._calculate_string_entropy(s) > 5.0])
        
        return {
            'total_strings': len(strings),
            'base64_like_strings': base64_count,
            'high_entropy_strings': high_entropy,
        }
    
    def _analyze_control_flow(self, tree: ast.AST) -> Dict[str, Any]:
        """Analyze code structure"""
        loops = sum(1 for _ in ast.walk(tree) if isinstance(_, (ast.For, ast.While)))
        conditions = sum(1 for _ in ast.walk(tree) if isinstance(_, ast.If))
        functions = sum(1 for _ in ast.walk(tree) if isinstance(_, ast.FunctionDef))
        classes = sum(1 for _ in ast.walk(tree) if isinstance(_, ast.ClassDef))
        
        return {
            'loop_count': loops,
            'condition_count': conditions,
            'function_def_count': functions,
            'class_def_count': classes,
            'cyclomatic_complexity': 1 + conditions + loops,
        }
    
    def _calculate_entropy(self, source_code: str) -> Dict[str, Any]:
        """Calculate code entropy"""
        char_entropy = self._calculate_string_entropy(source_code)
        
        return {
            'char_entropy': char_entropy,
            'is_high_entropy': char_entropy > 5.0,
        }
    
    def _calculate_string_entropy(self, s: str) -> float:
        """Shannon entropy"""
        if not s:
            return 0
        
        char_counts = Counter(s)
        total = len(s)
        entropy = 0
        
        for count in char_counts.values():
            prob = count / total
            if prob > 0:
                entropy -= prob * math.log2(prob)
        
        return entropy
    
    def _improved_pattern_detection(self, source_code: str, tree: ast.AST) -> Dict[str, Any]:
        """
        IMPROVED: Look for COMBINATIONS of patterns
        Single pattern = OK, Multiple = Suspicious
        """
        
        # Count patterns
        url_count = len(re.findall(r'https?://[^\s<>"{}|\\^`\[\]]+', source_code))
        ip_count = len(re.findall(r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b', source_code))
        
        # Obfuscation indicators
        obfuscation_score = 0
        obfuscation_score += len(re.findall(r'\\x[0-9a-f]{2}', source_code)) * 2  # Hex
        obfuscation_score += len(re.findall(r'chr\(\d+\)', source_code)) * 1.5  # Chr
        obfuscation_score += len(re.findall(r'\\[0-7]{3}', source_code))  # Octal
        
        # Dynamic execution
        dynamic_exec = len(re.findall(r'(exec\(|eval\(|compile\()', source_code))
        
        return {
            'url_count': url_count,
            'ip_count': ip_count,
            'obfuscation_score': obfuscation_score,
            'dynamic_exec_patterns_count': dynamic_exec,
        }
    
    def _calculate_risk_score(self, features: Dict, source_code: str) -> Dict[str, Any]:
        """
        NEW: Calculate overall risk score
        Combines multiple indicators intelligently
        """
        
        risk_points = 0
        max_points = 100
        
        # CRITICAL FACTORS (HIGH WEIGHT)
        if features.get('dangerous_function_calls', 0) > 0:
            risk_points += 30  # exec/eval is VERY bad
        
        if features.get('subprocess_shell_true', 0) > 0:
            risk_points += 20  # shell=True is dangerous
        
        if features.get('obfuscation_score', 0) > 10:
            risk_points += 20  # Heavy obfuscation
        
        # MEDIUM FACTORS
        if features.get('base64_like_strings', 0) > 2:
            risk_points += 10  # Multiple base64 strings
        
        if features.get('dynamic_exec_patterns_count', 0) > 1:
            risk_points += 10
        
        # LOW FACTORS (alone = not suspicious)
        if features.get('contextual_imports', 0) > 3 and features.get('safe_imports', 0) == 0:
            risk_points += 5  # ONLY dangerous imports, no safe ones
        
        # POSITIVE INDICATORS (reduce risk)
        if features.get('legitimacy_ratio', 0) > 0.5:
            risk_points -= 10  # More safe imports than suspicious
        
        if features.get('function_def_count', 0) > 3:
            risk_points -= 5  # Well-structured code
        
        if features.get('comment_lines', 0) > features.get('total_lines', 1) * 0.1:
            risk_points -= 5  # Well-documented code
        
        # Calculate final score (0.0 to 1.0)
        final_score = max(0, min(100, risk_points)) / 100
        
        return {
            'risk_score': final_score,
            'risk_points': risk_points,
            'suspicious_imports_count': features.get('contextual_imports', 0),  # For compatibility
            'system_function_calls': features.get('subprocess_shell_true', 0),  # For compatibility
            'network_function_calls': features.get('url_count', 0) + features.get('ip_count', 0),  # For compatibility
            'encoding_patterns_count': features.get('encoding_operations', 0),  # For compatibility
        }
    
    def _get_function_name(self, node: ast.Call) -> str:
        """Extract function name from Call node"""
        if isinstance(node.func, ast.Name):
            return node.func.id
        elif isinstance(node.func, ast.Attribute):
            return node.func.attr
        return None


# Testing function
if __name__ == "__main__":
    extractor = PythonMalwareFeatureExtractor()
    
    # Test 1: Legitimate web scraper
    print("="*60)
    print("TEST 1: Legitimate Web Scraper (Should be SAFE)")
    print("="*60)
    
    legitimate = """
import requests
import json

def fetch_api_data(url):
    headers = {'User-Agent': 'MyApp/1.0'}
    response = requests.get(url, headers=headers)
    return response.json()

data = fetch_api_data('https://api.github.com/users/github')
print(data['name'])
"""
    
    features = extractor.extract_features(legitimate)
    print(f"Risk Score: {features['risk_score']:.2%}")
    print(f"Safe Imports: {features['safe_imports']}")
    print(f"Contextual Imports: {features['contextual_imports']}")
    print(f"Dangerous Calls: {features['dangerous_function_calls']}")
    print()
    
    # Test 2: Actual malware
    print("="*60)
    print("TEST 2: Actual Malware (Should be DANGEROUS)")
    print("="*60)
    
    malware = """
import os
import subprocess
import base64

payload = "cHl0aG9uIC1jICdpbXBvcnQgb3M7IG9zLnN5c3RlbSgiY2FsYyIpJw=="
decoded = base64.b64decode(payload).decode()
subprocess.run(decoded, shell=True)
exec(decoded)
"""
    
    features = extractor.extract_features(malware)
    print(f"Risk Score: {features['risk_score']:.2%}")
    print(f"Dangerous Calls: {features['dangerous_function_calls']}")
    print(f"Shell=True: {features['subprocess_shell_true']}")
    print(f"Base64 Strings: {features['base64_like_strings']}")
    print()