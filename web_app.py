#!/usr/bin/env python3
"""
MalScan AI - Bootstrap Version Matching Original Design
With Firebase Integration
"""

from flask import Flask, render_template, request, jsonify, flash, redirect, url_for, session
import joblib
import json
import pandas as pd
from feature_extractor import PythonMalwareFeatureExtractor
import os
from datetime import datetime
import hashlib
import requests
from urllib.parse import urlparse
from functools import wraps

app = Flask(__name__)
app.secret_key = 'change-this-secret-key-in-production'

# Initialize Firebase
try:
    from firebase_db import FirebaseDatabase
    db = FirebaseDatabase('firebase-credentials.json')
    print("✅ Firebase connected")
except Exception as e:
    print(f"⚠️ Firebase not initialized: {e}")
    print("The app will run but without database functionality")
    db = None

class MalScanWebService:
    def __init__(self):
        try:
            self.model = joblib.load('models/malscan_model.joblib')
            self.scaler = joblib.load('models/malscan_scaler.joblib')
            
            with open('models/malscan_metadata.json', 'r') as f:
                self.metadata = json.load(f)
            
            self.feature_extractor = PythonMalwareFeatureExtractor()
            self.feature_columns = self.metadata['feature_columns']
            self.is_loaded = True
            print("✅ Model loaded successfully")
            
        except Exception as e:
            print(f"❌ Error loading model: {e}")
            self.is_loaded = False

    def _locate_suspicious_lines(self, code, suspicious_features):
        """
        Helper function to find line numbers for suspicious patterns.
        Returns a dictionary: {line_number: 'reason'}
        """
        code_lines = code.split('\n')
        highlighted_lines = {} # Format: {line_index: "Reason"}
        
        # Keywords to look for based on features
        keywords = {
            'import': ['import ', 'from '],
            'function': ['exec(', 'eval(', 'os.system', 'subprocess'],
            'network': ['socket', 'requests', 'urllib', 'http'],
            'system': ['sys.', 'os.', 'platform'],
            'obfuscation': ['base64', 'rot13', 'lambda']
        }

        # Check which categories triggered warnings
        active_categories = [f['category'] for f in suspicious_features]

        for i, line in enumerate(code_lines):
            line_content = line.strip()
            
            # Skip empty lines or comments
            if not line_content or line_content.startswith('#'):
                continue

            for category in active_categories:
                # If this category is active, look for its keywords in this line
                if category in keywords:
                    for key in keywords[category]:
                        if key in line_content:
                            highlighted_lines[i + 1] = f"{category.title()} detected"
                            break 
                            
        return highlighted_lines
    
    def scan_code(self, code: str, filename: str = "uploaded_file.py"):
        """Scan Python code and return detailed results"""
        if not self.is_loaded:
            return {"error": "Model not loaded properly"}
        
        try:
            scan_id = hashlib.md5((code + str(datetime.now())).encode()).hexdigest()[:16]
            features = self.feature_extractor.extract_features(code)
            feature_df = pd.DataFrame([features])
            
            for col in feature_df.columns:
                if feature_df[col].dtype == 'object':
                    sample_val = feature_df[col].iloc[0]
                    if isinstance(sample_val, list):
                        feature_df[col] = feature_df[col].apply(lambda x: len(x) if isinstance(x, list) else 0)
                    elif isinstance(sample_val, bool):
                        feature_df[col] = feature_df[col].astype(int)
                    else:
                        feature_df[col] = pd.to_numeric(feature_df[col], errors='coerce').fillna(0)
            
            feature_df = feature_df.fillna(0)
            
            for col in self.feature_columns:
                if col not in feature_df.columns:
                    feature_df[col] = 0
            
            X = feature_df[self.feature_columns]
            
            if self.metadata['model_type'] in ['LogisticRegression', 'SVC']:
                X = self.scaler.transform(X)

            prediction = self.model.predict(X)[0]
            probabilities = self.model.predict_proba(X)[0]
            
            # Get suspicious probability
            suspicious_prob = float(probabilities[1])
            suspicious_confidence = suspicious_prob * 100  # Convert to percentage
            
            # DECISION THRESHOLD - 40% (Balanced)
            MALICIOUS_THRESHOLD = 40
            
            # Override prediction based on threshold
            # DECISION THRESHOLDS
# 0-20%: LOW (Green)
# 21-60%: MEDIUM (Orange)
# 61%+: HIGH (Red)

            if suspicious_confidence >= 51:
                final_prediction = 'suspicious'
                risk_level_data = {"level": "HIGH", "color": "danger", "icon": "🚨"}
            elif suspicious_confidence >= 31:
                final_prediction = 'suspicious'
                risk_level_data = {"level": "MEDIUM", "color": "warning", "icon": "⚠️"}
            else:
                final_prediction = 'benign'
                risk_level_data = {"level": "LOW", "color": "success", "icon": "✅"}
            
            suspicious_features = self._analyze_features(features)
            if final_prediction == 'suspicious' and len(suspicious_features) == 0:
                suspicious_features.append({
        'name': 'AI Model Detection',
        'description': 'AI model detected suspicious patterns in the code structure',
        'value': suspicious_confidence,
        'category': 'model'
    })

            line_highlights = self._locate_suspicious_lines(code, suspicious_features)
            line_highlights = self._locate_suspicious_lines(code, suspicious_features)
            code_stats = self._get_code_stats(code, features)
            
            result = {
                'scan_id': scan_id,
                'filename': filename,
                'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                'prediction': final_prediction,
                'suspicious_confidence': suspicious_confidence,
                'confidence': suspicious_confidence,
                'suspicious_probability': suspicious_confidence, 
                'benign_probability': 100 - suspicious_confidence,  
                'risk_level': risk_level_data,
                'code_stats': code_stats,
                'suspicious_features': suspicious_features,
                'recommendations': self._get_recommendations(suspicious_features, final_prediction),
                'code_sample': code, # Pass the FULL code, not just a snippet
                'line_highlights': line_highlights # <--- Add this to result
            }
            
            return result
            
            return result
            
        except Exception as e:
            return {"error": f"Analysis failed: {str(e)}"}
    
    def _get_risk_level(self, confidence, prediction):
        if prediction == 'suspicious':
            if confidence > 0.9:
                return {"level": "HIGH", "color": "danger", "icon": "🚨"}
            elif confidence > 0.7:
                return {"level": "MEDIUM", "color": "warning", "icon": "⚠️"}
            else:
                return {"level": "LOW", "color": "info", "icon": "ℹ️"}
        else:
            return {"level": "SAFE", "color": "success", "icon": "✅"}
    
    def _get_code_stats(self, code, features):
        return {
            'lines_of_code': features.get('total_lines', len(code.split('\n'))),
            'imports_count': features.get('total_imports', 0),
            'functions_count': features.get('function_def_count', 0),
            'complexity': features.get('cyclomatic_complexity', 0),
            'entropy': round(features.get('char_entropy', 0), 2)
        }
    
    def _analyze_features(self, features):
        suspicious = []
        checks = [
        ('suspicious_imports_count', 'Suspicious imports detected', 0, 'import'),
        ('dangerous_function_calls', 'Dangerous functions used (exec, eval)', 0, 'function'),
        ('obfuscation_score', 'Code obfuscation detected', 3, 'obfuscation'),
        ('network_function_calls', 'Network operations found', 0, 'network'),
        ('system_function_calls', 'System commands detected', 0, 'system'),
        ('base64_like_strings', 'Base64 encoded strings found', 0, 'encoding'),
    ]
    
        for feature_name, description, threshold, category in checks:
            value = features.get(feature_name, 0)
            if value > threshold:
                suspicious.append({
                'name': description,
                'description': description,  # Add description field
                'value': value,
                'category': category
            })
    
        return suspicious
        
       
    def _get_recommendations(self, suspicious_features, prediction):
        if prediction == 'benign' and len(suspicious_features) == 0:
            return ["✅ Code appears safe", "✅ No suspicious patterns detected"]
        
        recommendations = []
        categories = [item['category'] for item in suspicious_features]
        
        if 'import' in categories:
            recommendations.append("⚠️ Review imported modules")
        if 'function' in categories:
            recommendations.append("🚨 Avoid using exec() and eval()")
        if 'obfuscation' in categories:
            recommendations.append("🔍 Code appears obfuscated")
        if 'network' in categories:
            recommendations.append("🌐 Review network connections")
        if 'system' in categories:
            recommendations.append("💻 System commands detected")
        if prediction == 'suspicious':
            recommendations.append("🛡️ DO NOT EXECUTE without review")
        
        return recommendations if recommendations else ["ℹ️ Manual review recommended"]

scanner_service = MalScanWebService()

# ==================== NEW: URL FETCHING HELPER FUNCTION ====================

def fetch_code_from_url(url):
    """
    Fetch Python code from a URL with comprehensive error handling.
    
    Args:
        url (str): The URL to fetch code from
        
    Returns:
        tuple: (success: bool, code_or_error: str, filename: str)
    """
    try:
        # Validate URL format
        parsed = urlparse(url)
        if not parsed.scheme in ['http', 'https']:
            return False, "Invalid URL: Must start with http:// or https://", "unknown.py"
        
        # Convert GitHub URLs to raw format if needed
        if 'github.com' in url and 'raw.githubusercontent.com' not in url:
            # Convert: github.com/user/repo/blob/main/file.py
            # To: raw.githubusercontent.com/user/repo/main/file.py
            url = url.replace('github.com', 'raw.githubusercontent.com').replace('/blob/', '/')
            print(f"🔄 Converted to raw URL: {url}")
        
        # Set timeout and headers
        headers = {
            'User-Agent': 'MalScan-AI/1.0 (Python Malware Scanner)',
            'Accept': 'text/plain, text/x-python, */*'
        }
        
        print(f"🌐 Fetching code from: {url}")
        
        # Make the request with timeout
        response = requests.get(url, headers=headers, timeout=10)
        
        # Check for HTTP errors
        if response.status_code == 404:
            return False, "❌ URL not found (404). Please check the URL and try again.", "unknown.py"
        elif response.status_code == 403:
            return False, "❌ Access forbidden (403). The URL may require authentication.", "unknown.py"
        elif response.status_code >= 400:
            return False, f"❌ HTTP Error {response.status_code}: Failed to fetch the URL.", "unknown.py"
        
        # Get the content
        code = response.text
        
        # Validate that it's not empty
        if not code or not code.strip():
            return False, "❌ The URL returned empty content.", "unknown.py"
        
        # Check if it looks like Python code (basic validation)
        if len(code) < 10:
            return False, "❌ The fetched content is too short to be valid Python code.", "unknown.py"
        
        # Extract filename from URL
        filename = parsed.path.split('/')[-1] if parsed.path else "fetched_code.py"
        if not filename.endswith('.py'):
            filename += '.py'
        
        print(f"✅ Successfully fetched {len(code)} characters from URL")
        return True, code, filename
        
    except requests.exceptions.Timeout:
        return False, "❌ Request timeout: The server took too long to respond.", "unknown.py"
    except requests.exceptions.ConnectionError:
        return False, "❌ Connection error: Unable to reach the URL. Check your internet connection.", "unknown.py"
    except requests.exceptions.TooManyRedirects:
        return False, "❌ Too many redirects: The URL redirected too many times.", "unknown.py"
    except requests.exceptions.RequestException as e:
        return False, f"❌ Request failed: {str(e)}", "unknown.py"
    except Exception as e:
        return False, f"❌ Unexpected error: {str(e)}", "unknown.py"

def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            flash('Please log in to access this page', 'warning')
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated_function

# ==================== ROUTES ====================

@app.route('/register', methods=['GET', 'POST'])
def register():
    if not db:
        flash('Database not available', 'danger')
        return redirect(url_for('index'))
    
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        email = request.form.get('email', '').strip()
        password = request.form.get('password', '')
        confirm = request.form.get('confirm_password', '')
        
        if not username or not email or not password:
            flash('All fields are required', 'danger')
            return redirect(url_for('register'))
        
        if password != confirm:
            flash('Passwords do not match', 'danger')
            return redirect(url_for('register'))
        
        if len(password) < 6:
            flash('Password must be at least 6 characters', 'danger')
            return redirect(url_for('register'))
        
        result = db.register_user(username, email, password)
        
        if result['success']:
            flash('Registration successful! Please log in.', 'success')
            return redirect(url_for('login'))
        else:
            flash(result['error'], 'danger')
            return redirect(url_for('register'))
    
    # CHANGED: Use render_template pointing to file
    return render_template('auth.html', page='register')

@app.route('/login', methods=['GET', 'POST'])
def login():
    if not db:
        flash('Database not available', 'danger')
        return redirect(url_for('index'))
    
    if request.method == 'POST':
        email = request.form.get('email', '').strip()
        password = request.form.get('password', '')
        
        if not email or not password:
            flash('Email and password are required', 'danger')
            return redirect(url_for('login'))
        
        result = db.login_user(email, password)
        
        if result['success']:
            session['user_id'] = result['user']['id']
            session['username'] = result['user']['username']
            session['email'] = result['user']['email']
            flash(f'Welcome back, {result["user"]["username"]}!', 'success')
            return redirect(url_for('index'))
        else:
            flash(result['error'], 'danger')
            return redirect(url_for('login'))
    
    # CHANGED: Use render_template pointing to file
    return render_template('auth.html', page='login')

@app.route('/logout')
def logout():
    username = session.get('username', 'User')
    session.clear()
    flash(f'Goodbye, {username}!', 'info')
    return redirect(url_for('index'))

@app.route('/', methods=['GET', 'POST'])
def index():
    result = None
    
    if request.method == 'POST':
        try:
            upload_method = request.form.get('upload_method', 'file')
            filename = "uploaded_code.py"
            code = ""
            
            if upload_method == 'file':
                file = request.files.get('file')
                if not file or not file.filename:
                    flash('Please select a file to upload', 'danger')
                    return redirect(url_for('index'))
                if not file.filename.endswith('.py'):
                    flash('Please upload a valid Python (.py) file', 'danger')
                    return redirect(url_for('index'))
                filename = file.filename
                code = file.read().decode('utf-8')

             # URL FETCH (NEW)
            elif upload_method == 'url':
                url = request.form.get('url', '').strip()
                
                if not url:
                    flash('Please enter a URL', 'danger')
                    return redirect(url_for('index'))
                
                # Fetch code from URL
                success, code_or_error, filename = fetch_code_from_url(url)
                
                if not success:
                    # Show error message to user
                    flash(code_or_error, 'danger')
                    return redirect(url_for('index'))
                
                # Success! Use the fetched code
                code = code_or_error
                print(f"🌐 Code fetched from URL: {url}")
                print(f"📄 Filename: {filename}")
            
            elif upload_method == 'text':
                code = request.form.get('code_text', '')
                if not code.strip():
                    flash('Please paste some Python code', 'danger')
                    return redirect(url_for('index'))
                filename = "pasted_code.py"
            
            if code:
                result = scanner_service.scan_code(code, filename)
                
                if 'error' in result:
                    flash(f'Scan failed: {result["error"]}', 'danger')
                    result = None
                else:
                    user_id = session.get('user_id')
                    if user_id and db:
                        db.save_scan(result, user_id)
                        print(f"✅ Scan saved to Firebase (user_id: {user_id})")
                    else:
                        print("ℹ️ Guest scan - NOT saved to database")
        
        except Exception as e:
            flash(f'An error occurred: {str(e)}', 'danger')
            print(f"❌ Error in index route: {e}")
    
    user = None
    if 'user_id' in session and db:
        user = db.get_user_by_id(session['user_id'])
    
    # Normalize result fields to match template expectations
    if result and 'error' not in result:
        # Map malicious_probability to suspicious_probability if needed
        if 'suspicious_probability' not in result and 'malicious_probability' in result:
            result['suspicious_probability'] = result['malicious_probability']
        
        # Ensure all required fields exist with default values
        result.setdefault('suspicious_probability', 0)
        result.setdefault('benign_probability', 0)
        result.setdefault('confidence', 0)
    
    # CHANGED: Use render_template pointing to file
    return render_template('index.html', result=result, user=user)
@app.route('/history')
def history():
    """Enhanced scan history page - HANDLES UNREGISTERED USERS"""
    if not db:
        flash('Database not available', 'warning')
        return redirect(url_for('index'))
    
    user_id = session.get('user_id')
    
    if not user_id:
        return render_template('guest.html')
    
    # Get scan history from Firebase
    scans = db.get_scan_history(user_id=user_id, limit=50)
    
    # Sort by timestamp in Python (newest first)
    if scans:
        scans = sorted(scans, key=lambda x: x.get('timestamp', ''), reverse=True)
    
    user = db.get_user_by_id(user_id)
    
    return render_template('history.html', scans=scans, user=user)

@app.route('/profile')
@login_required
def profile():
    if not db:
        flash('Database not available', 'warning')
        return redirect(url_for('index'))
    
    user = db.get_user_by_id(session['user_id'])
    stats = db.get_user_stats(session['user_id'])
    recent_scans = db.get_scan_history(user_id=session['user_id'], limit=10)
    
    # CHANGED: Use render_template pointing to file
    return render_template('profile.html', user=user, stats=stats, scans=recent_scans)

@app.route('/scan/<scan_id>')
def view_scan(scan_id):
    """View detailed scan results - IMPROVED VERSION"""
    if not db:
        flash('Database not available', 'warning')
        return redirect(url_for('index'))
    
    scan = db.get_scan_by_id(scan_id)
    
    if not scan:
        flash('Scan not found', 'error')
        return redirect(url_for('history'))
    
    # Check if user owns this scan (if logged in)
    user_id = session.get('user_id')
    if user_id and scan.get('user_id') != user_id:
        flash('Access denied', 'error')
        return redirect(url_for('history'))
    
    # Convert scan data to match result format - WITH ERROR HANDLING
    result = {
        'scan_id': scan.get('scan_id', 'unknown'),
        'filename': scan.get('filename', 'Unknown file'),
        'timestamp': scan.get('timestamp', 'Unknown time'),
        'prediction': scan.get('prediction', 'benign'),
        'benign_probability': float(scan.get('benign_probability') or 0),
'suspicious_probability': float(scan.get('suspicious_probability') or 0),
'confidence': float(scan.get('confidence') or 0),
        'risk_level': {
            'level': scan.get('risk_level', 'UNKNOWN'),
            'color': 'info',
            'icon': 'ℹ️'
        },
        'code_stats': scan.get('code_stats', {
            'lines_of_code': 0,
            'imports_count': 0,
            'functions_count': 0,
            'complexity': 0,
            'entropy': 0
        }),
        'suspicious_features': scan.get('suspicious_features', []),
        'code_sample': scan.get('code_sample', 'No code sample available')
    }
    
    user = None
    if user_id:
        user = db.get_user_by_id(user_id)
    
    # CHANGED: Use render_template pointing to file
    return render_template('index.html', result=result, user=user)

@app.route('/download_report/<scan_id>')
@login_required
def download_report(scan_id):
    """Generate and download beautiful PDF report"""
    from reportlab.lib.pagesizes import letter, A4
    from reportlab.lib import colors
    from reportlab.lib.units import inch
    from reportlab.platypus import (SimpleDocTemplate, Table, TableStyle, Paragraph, 
                                   Spacer, PageBreak, Image, HRFlowable)
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_RIGHT
    from reportlab.pdfgen import canvas
    from io import BytesIO
    from flask import send_file
    from datetime import datetime
    
    if not db:
        flash('Database not available', 'warning')
        return redirect(url_for('index'))
    
    scan = db.get_scan_by_id(scan_id)
    if not scan:
        flash('Scan not found', 'error')
        return redirect(url_for('history'))
    
    # Create PDF in memory
    buffer = BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=letter,
                           rightMargin=72, leftMargin=72,
                           topMargin=72, bottomMargin=18)
    
    # Custom styles
    styles = getSampleStyleSheet()
    
    # Title style
    title_style = ParagraphStyle(
        'CustomTitle',
        parent=styles['Heading1'],
        fontSize=24,
        textColor=colors.HexColor('#dc3545'),
        spaceAfter=30,
        alignment=TA_CENTER,
        fontName='Helvetica-Bold'
    )
    
    # Heading style
    heading_style = ParagraphStyle(
        'CustomHeading',
        parent=styles['Heading2'],
        fontSize=16,
        textColor=colors.HexColor('#2c3e50'),
        spaceAfter=12,
        spaceBefore=12,
        fontName='Helvetica-Bold'
    )
    
    # Subheading style
    subheading_style = ParagraphStyle(
        'CustomSubHeading',
        parent=styles['Heading3'],
        fontSize=12,
        textColor=colors.HexColor('#34495e'),
        spaceAfter=6,
        fontName='Helvetica-Bold'
    )
    
    # Body text style
    body_style = ParagraphStyle(
        'CustomBody',
        parent=styles['Normal'],
        fontSize=10,
        textColor=colors.HexColor('#2c3e50'),
        spaceAfter=6
    )
    
    elements = []
    
    # ============= HEADER SECTION =============
    # Logo/Icon placeholder (you can add actual logo here)
    elements.append(Spacer(1, 0.2*inch))
    
    # Title
    title = Paragraph("<b>🔒 MalScan AI</b>", title_style)
    elements.append(title)
    
    subtitle = Paragraph("Python Malware Analysis Report", ParagraphStyle(
        'subtitle',
        parent=styles['Normal'],
        fontSize=14,
        textColor=colors.HexColor('#7f8c8d'),
        alignment=TA_CENTER,
        spaceAfter=20
    ))
    elements.append(subtitle)
    
    # Horizontal line
    elements.append(HRFlowable(width="100%", thickness=2, 
                              color=colors.HexColor('#dc3545'),
                              spaceBefore=10, spaceAfter=20))
    
    # ============= SUMMARY BADGE =============
    prediction = scan.get('prediction', 'unknown').upper()
    confidence = float(scan.get('confidence', 0))
    risk_level = scan.get('risk_level', 'UNKNOWN')
    
    # Determine colors based on risk
    if risk_level == 'HIGH':
        badge_color = colors.HexColor('#dc3545')  # Red
        badge_text_color = colors.white
    elif risk_level == 'MEDIUM':
        badge_color = colors.HexColor('#ffc107')  # Yellow/Orange
        badge_text_color = colors.black
    elif risk_level == 'LOW':
        badge_color = colors.HexColor('#28a745')  # Green
        badge_text_color = colors.white
    else:
        badge_color = colors.HexColor('#6c757d')  # Gray
        badge_text_color = colors.white
    
    # Summary box
    summary_data = [[
        Paragraph(f"<b>{prediction}</b>", ParagraphStyle(
            'summary',
            fontSize=14,
            textColor=badge_text_color,
            alignment=TA_CENTER
        )),
        Paragraph(f"<b>{confidence:.1f}%</b><br/>Confidence", ParagraphStyle(
            'confidence',
            fontSize=11,
            textColor=badge_text_color,
            alignment=TA_CENTER
        )),
        Paragraph(f"<b>{risk_level}</b><br/>Risk Level", ParagraphStyle(
            'risk',
            fontSize=11,
            textColor=badge_text_color,
            alignment=TA_CENTER
        ))
    ]]
    
    summary_table = Table(summary_data, colWidths=[2*inch, 2*inch, 2*inch])
    summary_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, -1), badge_color),
        ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
        ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
        ('PADDING', (0, 0), (-1, -1), 20),
        ('ROUNDEDCORNERS', [10, 10, 10, 10]),
    ]))
    
    elements.append(summary_table)
    elements.append(Spacer(1, 0.3*inch))
    
    # ============= SCAN DETAILS SECTION =============
    elements.append(Paragraph("📋 Scan Information", heading_style))
    
    scan_details_data = [
        ['File Name:', scan.get('filename', 'N/A')],
        ['Scan Date & Time:', scan.get('timestamp', 'N/A')],
        ['Scan ID:', scan.get('scan_id', 'N/A')],
        ['File Type:', 'Python Script (.py)'],
        ['Scanner Version:', 'MalScan AI v2.1']
    ]
    
    scan_table = Table(scan_details_data, colWidths=[2*inch, 4*inch])
    scan_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (0, -1), colors.HexColor('#f8f9fa')),
        ('TEXTCOLOR', (0, 0), (-1, -1), colors.HexColor('#2c3e50')),
        ('ALIGN', (0, 0), (0, -1), 'RIGHT'),
        ('ALIGN', (1, 0), (1, -1), 'LEFT'),
        ('FONTNAME', (0, 0), (0, -1), 'Times-Roman'),
        ('FONTNAME', (1, 0), (1, -1), 'Times-Roman'),
        ('FONTSIZE', (0, 0), (-1, -1), 10),
        ('PADDING', (0, 0), (-1, -1), 8),
        ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#dee2e6')),
        ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
    ]))
    
    elements.append(scan_table)
    elements.append(Spacer(1, 0.3*inch))
    
    # ============= CODE STATISTICS =============
    code_stats = scan.get('code_stats', {})
    if code_stats:
        elements.append(Paragraph("📊 Code Statistics", heading_style))
        
        stats_data = [
            ['Lines of Code', str(code_stats.get('lines_of_code', 'N/A'))],
            ['Import Statements', str(code_stats.get('imports_count', 'N/A'))],
            ['Function Definitions', str(code_stats.get('functions_count', 'N/A'))],
            ['Cyclomatic Complexity', str(code_stats.get('complexity', 'N/A'))],
            ['Character Entropy', str(code_stats.get('entropy', 'N/A'))]
        ]
        
        stats_table = Table(stats_data, colWidths=[3*inch, 3*inch])
        stats_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#e9ecef')),
            ('BACKGROUND', (0, 1), (-1, -1), colors.white),
            ('TEXTCOLOR', (0, 0), (-1, -1), colors.HexColor('#2c3e50')),
            ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
            ('FONTNAME', (0, 0), (-1, 0), 'Times-Roman'),
            ('FONTNAME', (0, 1), (-1, -1), 'Times-Roman'),
            ('FONTSIZE', (0, 0), (-1, -1), 12),
            ('PADDING', (0, 0), (-1, -1), 10),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#dee2e6')),
        ]))
        
        elements.append(stats_table)
        elements.append(Spacer(1, 0.3*inch))
    
    # ============= DETECTED ISSUES =============
    suspicious_features = scan.get('suspicious_features', [])
    
    elements.append(Paragraph("⚠️ Security Analysis", heading_style))
    
    if suspicious_features and len(suspicious_features) > 0:
        for idx, feature in enumerate(suspicious_features, 1):
            # Issue box
            issue_data = [[
                Paragraph(f"<b>Issue #{idx}: {feature.get('name', 'Unknown Issue')}</b>", 
                         subheading_style),
            ]]
            
            issue_table = Table(issue_data, colWidths=[6*inch])
            issue_table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, -1), colors.HexColor('#fff3cd')),
                ('TEXTCOLOR', (0, 0), (-1, -1), colors.HexColor('#856404')),
                ('PADDING', (0, 0), (-1, -1), 10),
                ('ROUNDEDCORNERS', [5, 5, 5, 5]),
            ]))
            
            elements.append(issue_table)
            
            # Description
            desc = Paragraph(f"<b>Description:</b> {feature.get('description', 'No description available')}", 
                           body_style)
            elements.append(desc)
            
            # Category
            category = Paragraph(f"<b>Category:</b> {feature.get('category', 'N/A').title()}", 
                               body_style)
            elements.append(category)
            
            # Value if available
            if 'value' in feature:
                value = Paragraph(f"<b>Detected Value:</b> {feature.get('value')}", 
                                body_style)
                elements.append(value)
            
            elements.append(Spacer(1, 0.15*inch))
    else:
        # No issues found - success message
        clean_data = [[
            Paragraph("✅ <b>No Security Issues Detected</b><br/>The analyzed code appears to be clean and safe.", 
                     ParagraphStyle('clean',
                                   parent=body_style,
                                   fontSize=12,
                                   textColor=colors.HexColor('#155724'),
                                   alignment=TA_CENTER))
        ]]
        
        clean_table = Table(clean_data, colWidths=[6*inch])
        clean_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, -1), colors.HexColor('#d4edda')),
            ('PADDING', (0, 0), (-1, -1), 15),
            ('ROUNDEDCORNERS', [5, 5, 5, 5]),
        ]))
        
        elements.append(clean_table)
    
    elements.append(Spacer(1, 0.3*inch))
    
    # ============= RECOMMENDATIONS =============
    recommendations = scan.get('recommendations', [])
    if recommendations and len(recommendations) > 0:
        elements.append(Paragraph("💡 Recommendations", heading_style))
        
        for rec in recommendations:
            bullet = Paragraph(f"• {rec}", body_style)
            elements.append(bullet)
        
        elements.append(Spacer(1, 0.3*inch))
    
    # ============= FOOTER =============
    elements.append(Spacer(1, 0.5*inch))
    elements.append(HRFlowable(width="100%", thickness=1, 
                              color=colors.HexColor('#dee2e6')))
    
    footer_text = Paragraph(
        f"<i>Report generated by MalScan AI on {datetime.now().strftime('%Y-%m-%d at %H:%M:%S')}</i><br/>"
        f"<i>This report is for informational purposes only. Always verify findings independently.</i>",
        ParagraphStyle('footer',
                      parent=styles['Normal'],
                      fontSize=8,
                      textColor=colors.HexColor('#6c757d'),
                      alignment=TA_CENTER,
                      spaceAfter=10)
    )
    elements.append(footer_text)
    
    # Build PDF
    doc.build(elements)
    buffer.seek(0)
    
    return send_file(
        buffer,
        as_attachment=True,
        download_name=f'malscan_report_{scan_id}.pdf',
        mimetype='application/pdf'
    )

if __name__ == '__main__':
    if not scanner_service.is_loaded:
        print("❌ Model not loaded! Please check your model files.")
        exit(1)
    
    print("\n" + "="*60)
    print("🚀 MalScan AI - Organized Version")
    print("="*60)
    print("\n📋 Server Information:")
    print(f"   URL: http://localhost:5000")
    print(f"   Model: {'✅ Loaded' if scanner_service.is_loaded else '❌ Not loaded'}")
    print(f"   Database: {'✅ Firebase' if db else '⚠️ Not connected'}")
    print("\n" + "="*60 + "\n")
    
    app.run(debug=True, host='0.0.0.0', port=5000)