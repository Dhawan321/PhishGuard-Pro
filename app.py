"""
PhishGuard Pro - Advanced Multi-Threat Analysis Platform
URL Phishing Detection | Malware Analysis | APK Security Scanning
"""

from flask import Flask, request, jsonify
from flask_cors import CORS
import re
import hashlib
import base64
from urllib.parse import urlparse
from datetime import datetime
import mimetypes

app = Flask(__name__)
CORS(app)

app.config['JSON_SORT_KEYS'] = False
app.config['MAX_CONTENT_LENGTH'] = 50 * 1024 * 1024  # 50MB max file size

# ===================================
# URL Phishing Detector
# ===================================
class PhishingDetector:
    """Advanced phishing detection with multiple analysis rules"""
    
    def __init__(self):
        self.suspicious_keywords = [
            'login', 'secure', 'verify', 'update', 'bank', 'account',
            'confirm', 'suspend', 'reset', 'password', 'validate',
            'urgent', 'security', 'alert', 'warning', 'paypal', 'ebay'
        ]
        
        self.suspicious_tlds = [
            '.tk', '.ml', '.ga', '.cf', '.gq', '.zip', '.xyz', '.top',
            '.work', '.click', '.link', '.download', '.racing', '.loan'
        ]
        
        self.url_shorteners = [
            'bit.ly', 'tinyurl', 'goo.gl', 't.co', 'ow.ly', 'is.gd',
            'buff.ly', 'adf.ly', 'bitly.com', 'short.link'
        ]
    
    def analyze_url(self, url):
        """Comprehensive URL phishing analysis"""
        score = 0
        reasons = []
        
        url_lower = url.lower()
        
        try:
            parsed = urlparse(url if url.startswith('http') else f'https://{url}')
            domain = parsed.netloc or parsed.path.split('/')[0]
        except:
            return {
                'error': 'Invalid URL format',
                'score': 100,
                'level': 'High Risk'
            }
        
        # Detection rules
        if len(url) > 75:
            score += 15
            reasons.append({
                'text': f'Unusually long URL ({len(url)} characters)',
                'severity': 'medium',
                'icon': 'fa-ruler-horizontal'
            })
        
        found_keywords = [kw for kw in self.suspicious_keywords if kw in url_lower]
        for keyword in found_keywords:
            score += 15
            reasons.append({
                'text': f'Suspicious keyword: "{keyword}"',
                'severity': 'high' if keyword in ['bank', 'password'] else 'medium',
                'icon': 'fa-exclamation-triangle'
            })
        
        if '@' in url:
            score += 20
            reasons.append({
                'text': 'Contains "@" symbol - URL obfuscation',
                'severity': 'high',
                'icon': 'fa-at'
            })
        
        if re.search(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', url):
            score += 25
            reasons.append({
                'text': 'Using IP address instead of domain',
                'severity': 'high',
                'icon': 'fa-server'
            })
        
        if domain and re.search(r'\d', domain):
            score += 10
            reasons.append({
                'text': 'Domain contains numbers',
                'severity': 'medium',
                'icon': 'fa-hashtag'
            })
        
        if url.count('.') > 3:
            score += 10
            reasons.append({
                'text': 'Excessive subdomains detected',
                'severity': 'medium',
                'icon': 'fa-circle-nodes'
            })
        
        score = min(score, 100)
        
        if not reasons:
            reasons.append({
                'text': 'No obvious phishing indicators detected',
                'severity': 'safe',
                'icon': 'fa-check-circle'
            })
        
        level = 'High Risk' if score >= 60 else 'Medium Risk' if score >= 30 else 'Low Risk'
        
        return {
            'analysis_id': hashlib.md5(f"{url}{datetime.now()}".encode()).hexdigest()[:12],
            'score': score,
            'level': level,
            'reasons': reasons,
            'domain': domain,
            'timestamp': datetime.now().isoformat()
        }

# ===================================
# Malware Detector
# ===================================
class MalwareDetector:
    """File-based malware detection and analysis"""
    
    def __init__(self):
        self.dangerous_extensions = [
            '.exe', '.dll', '.bat', '.cmd', '.com', '.scr', '.vbs',
            '.js', '.jar', '.msi', '.ps1', '.sh', '.pif', '.cpl'
        ]
        
        self.suspicious_patterns = [
            b'cmd.exe', b'powershell', b'eval(', b'exec(',
            b'system(', b'wget', b'curl', b'download',
            b'base64_decode', b'shell_exec', b'<script>'
        ]
        
        self.archive_types = ['.zip', '.rar', '.7z', '.tar', '.gz']
    
    def analyze_file(self, file_data, filename):
        """Analyze file for malware indicators"""
        score = 0
        reasons = []
        
        file_ext = '.' + filename.split('.')[-1].lower() if '.' in filename else ''
        file_size = len(file_data)
        
        # Check file extension
        if file_ext in self.dangerous_extensions:
            score += 30
            reasons.append({
                'text': f'Dangerous file type: {file_ext}',
                'severity': 'high',
                'icon': 'fa-file-code',
                'category': 'File Type'
            })
        
        # Check file size (very small or very large files)
        if file_size < 1024:
            score += 15
            reasons.append({
                'text': f'Suspiciously small file size: {file_size} bytes',
                'severity': 'medium',
                'icon': 'fa-weight',
                'category': 'File Size'
            })
        elif file_size > 100 * 1024 * 1024:
            score += 10
            reasons.append({
                'text': f'Very large file: {file_size / (1024*1024):.1f} MB',
                'severity': 'medium',
                'icon': 'fa-weight-hanging',
                'category': 'File Size'
            })
        
        # Pattern matching
        dangerous_patterns_found = []
        for pattern in self.suspicious_patterns:
            if pattern in file_data:
                dangerous_patterns_found.append(pattern.decode('utf-8', errors='ignore'))
        
        if dangerous_patterns_found:
            score += len(dangerous_patterns_found) * 15
            for pattern in dangerous_patterns_found[:5]:  # Limit to 5
                reasons.append({
                    'text': f'Malicious pattern detected: {pattern}',
                    'severity': 'high',
                    'icon': 'fa-virus',
                    'category': 'Code Analysis'
                })
        
        # Check for obfuscation
        if file_ext in ['.js', '.vbs', '.ps1']:
            # Check for excessive obfuscation
            if file_data.count(b'\\x') > 20 or file_data.count(b'%') > 30:
                score += 20
                reasons.append({
                    'text': 'Code obfuscation detected',
                    'severity': 'high',
                    'icon': 'fa-eye-slash',
                    'category': 'Obfuscation'
                })
        
        # Check PE header for executables
        if file_data.startswith(b'MZ'):
            score += 15
            reasons.append({
                'text': 'Windows executable detected',
                'severity': 'medium',
                'icon': 'fa-windows',
                'category': 'File Format'
            })
        
        # Calculate file hash
        file_hash = hashlib.sha256(file_data).hexdigest()
        
        score = min(score, 100)
        
        if not reasons or score == 0:
            reasons.append({
                'text': 'No obvious malware indicators detected',
                'severity': 'safe',
                'icon': 'fa-check-circle',
                'category': 'Overall'
            })
        
        level = 'High Risk' if score >= 60 else 'Medium Risk' if score >= 30 else 'Low Risk'
        
        return {
            'analysis_id': hashlib.md5(f"{filename}{datetime.now()}".encode()).hexdigest()[:12],
            'filename': filename,
            'file_type': file_ext,
            'file_size': file_size,
            'file_hash': file_hash,
            'score': score,
            'level': level,
            'reasons': reasons,
            'timestamp': datetime.now().isoformat()
        }

# ===================================
# APK Analyzer
# ===================================
class APKAnalyzer:
    """Android APK security analysis"""
    
    def __init__(self):
        self.dangerous_permissions = [
            'READ_SMS', 'SEND_SMS', 'RECEIVE_SMS',
            'READ_CONTACTS', 'WRITE_CONTACTS',
            'RECORD_AUDIO', 'CAMERA',
            'ACCESS_FINE_LOCATION', 'ACCESS_COARSE_LOCATION',
            'CALL_PHONE', 'READ_CALL_LOG',
            'SYSTEM_ALERT_WINDOW', 'REQUEST_INSTALL_PACKAGES',
            'WRITE_EXTERNAL_STORAGE', 'READ_EXTERNAL_STORAGE'
        ]
        
        self.suspicious_patterns = [
            b'android.telephony.SmsManager',
            b'runtime.exec',
            b'ProcessBuilder',
            b'getDeviceId',
            b'getSubscriberId',
            b'getSimSerialNumber',
            b'Base64.decode',
            b'DexClassLoader',
            b'reflection'
        ]
    
    def analyze_apk(self, file_data, filename):
        """Analyze APK file for security issues"""
        score = 0
        reasons = []
        
        # Verify APK signature (ZIP header)
        if not file_data.startswith(b'PK\x03\x04'):
            return {
                'error': 'Invalid APK file format',
                'score': 100,
                'level': 'High Risk'
            }
        
        file_size = len(file_data)
        
        # Check file size
        if file_size < 100 * 1024:  # Less than 100KB
            score += 20
            reasons.append({
                'text': f'Suspiciously small APK: {file_size / 1024:.1f} KB',
                'severity': 'high',
                'icon': 'fa-file',
                'category': 'File Size'
            })
        elif file_size > 100 * 1024 * 1024:  # More than 100MB
            score += 10
            reasons.append({
                'text': f'Very large APK: {file_size / (1024*1024):.1f} MB',
                'severity': 'medium',
                'icon': 'fa-file',
                'category': 'File Size'
            })
        
        # Search for dangerous permissions
        permissions_found = []
        for perm in self.dangerous_permissions:
            if perm.encode() in file_data:
                permissions_found.append(perm)
        
        if len(permissions_found) > 5:
            score += 25
            reasons.append({
                'text': f'Requests {len(permissions_found)} sensitive permissions',
                'severity': 'high',
                'icon': 'fa-shield-alt',
                'category': 'Permissions',
                'details': ', '.join(permissions_found[:5])
            })
        elif len(permissions_found) > 2:
            score += 15
            reasons.append({
                'text': f'Requests {len(permissions_found)} permissions',
                'severity': 'medium',
                'icon': 'fa-shield-alt',
                'category': 'Permissions',
                'details': ', '.join(permissions_found)
            })
        
        # Check for suspicious patterns
        patterns_found = []
        for pattern in self.suspicious_patterns:
            if pattern in file_data:
                patterns_found.append(pattern.decode('utf-8', errors='ignore'))
        
        if patterns_found:
            score += len(patterns_found) * 10
            for pattern in patterns_found[:5]:
                reasons.append({
                    'text': f'Suspicious API usage: {pattern}',
                    'severity': 'high',
                    'icon': 'fa-code',
                    'category': 'Code Analysis'
                })
        
        # Check for obfuscation
        if b'proguard' in file_data or b'obfuscate' in file_data:
            score += 10
            reasons.append({
                'text': 'Code obfuscation detected',
                'severity': 'medium',
                'icon': 'fa-eye-slash',
                'category': 'Obfuscation'
            })
        
        # Check for native libraries
        if b'.so' in file_data:
            score += 5
            reasons.append({
                'text': 'Contains native libraries',
                'severity': 'low',
                'icon': 'fa-book',
                'category': 'Native Code'
            })
        
        file_hash = hashlib.sha256(file_data).hexdigest()
        
        score = min(score, 100)
        
        if not reasons or score == 0:
            reasons.append({
                'text': 'No obvious security issues detected',
                'severity': 'safe',
                'icon': 'fa-check-circle',
                'category': 'Overall'
            })
        
        level = 'High Risk' if score >= 60 else 'Medium Risk' if score >= 30 else 'Low Risk'
        
        return {
            'analysis_id': hashlib.md5(f"{filename}{datetime.now()}".encode()).hexdigest()[:12],
            'filename': filename,
            'file_size': file_size,
            'file_hash': file_hash,
            'permissions_found': len(permissions_found),
            'score': score,
            'level': level,
            'reasons': reasons,
            'timestamp': datetime.now().isoformat()
        }

# Initialize detectors
phishing_detector = PhishingDetector()
malware_detector = MalwareDetector()
apk_analyzer = APKAnalyzer()

# Statistics
stats = {
    'total_requests': 0,
    'urls_analyzed': 0,
    'files_analyzed': 0,
    'apks_analyzed': 0,
    'threats_detected': 0
}

# ===================================
# API Routes
# ===================================

@app.route('/')
def index():
    """API documentation"""
    return jsonify({
        'name': 'PhishGuard Pro',
        'version': '2.0.0',
        'description': 'Multi-Threat Analysis Platform',
        'capabilities': [
            'URL Phishing Detection',
            'Malware File Analysis',
            'APK Security Scanning'
        ],
        'endpoints': {
            '/': 'API documentation',
            '/api/health': 'Health check',
            '/api/analyze-url': 'POST - Analyze URL for phishing',
            '/api/analyze-file': 'POST - Analyze file for malware',
            '/api/analyze-apk': 'POST - Analyze APK security',
            '/api/stats': 'GET - Usage statistics'
        }
    })

@app.route('/api/health', methods=['GET'])
def health_check():
    """Health check"""
    return jsonify({
        'status': 'healthy',
        'timestamp': datetime.now().isoformat(),
        'version': '2.0.0'
    })

@app.route('/api/analyze-url', methods=['POST'])
def analyze_url():
    """Analyze URL for phishing"""
    try:
        data = request.get_json()
        
        if not data or 'url' not in data:
            return jsonify({'error': 'Missing URL parameter', 'status': 'error'}), 400
        
        url = data['url'].strip()
        if not url:
            return jsonify({'error': 'URL cannot be empty', 'status': 'error'}), 400
        
        result = phishing_detector.analyze_url(url)
        
        if 'error' in result:
            return jsonify({'status': 'error', **result}), 400
        
        stats['urls_analyzed'] += 1
        if result['score'] >= 60:
            stats['threats_detected'] += 1
        
        return jsonify({'status': 'success', 'type': 'url', **result})
    
    except Exception as e:
        return jsonify({'error': str(e), 'status': 'error'}), 500

@app.route('/api/analyze-file', methods=['POST'])
def analyze_file():
    """Analyze file for malware"""
    try:
        if 'file' not in request.files:
            return jsonify({'error': 'No file uploaded', 'status': 'error'}), 400
        
        file = request.files['file']
        
        if file.filename == '':
            return jsonify({'error': 'Empty filename', 'status': 'error'}), 400
        
        file_data = file.read()
        
        result = malware_detector.analyze_file(file_data, file.filename)
        
        stats['files_analyzed'] += 1
        if result['score'] >= 60:
            stats['threats_detected'] += 1
        
        return jsonify({'status': 'success', 'type': 'malware', **result})
    
    except Exception as e:
        return jsonify({'error': str(e), 'status': 'error'}), 500

@app.route('/api/analyze-apk', methods=['POST'])
def analyze_apk():
    """Analyze APK file"""
    try:
        if 'file' not in request.files:
            return jsonify({'error': 'No APK file uploaded', 'status': 'error'}), 400
        
        file = request.files['file']
        
        if file.filename == '':
            return jsonify({'error': 'Empty filename', 'status': 'error'}), 400
        
        if not file.filename.lower().endswith('.apk'):
            return jsonify({'error': 'File must be an APK', 'status': 'error'}), 400
        
        file_data = file.read()
        
        result = apk_analyzer.analyze_apk(file_data, file.filename)
        
        if 'error' in result:
            return jsonify({'status': 'error', **result}), 400
        
        stats['apks_analyzed'] += 1
        if result['score'] >= 60:
            stats['threats_detected'] += 1
        
        return jsonify({'status': 'success', 'type': 'apk', **result})
    
    except Exception as e:
        return jsonify({'error': str(e), 'status': 'error'}), 500

@app.route('/api/stats', methods=['GET'])
def get_stats():
    """Get statistics"""
    return jsonify({
        'status': 'success',
        'statistics': stats,
        'timestamp': datetime.now().isoformat()
    })

@app.before_request
def track_request():
    """Track requests"""
    if request.endpoint in ['analyze_url', 'analyze_file', 'analyze_apk']:
        stats['total_requests'] += 1

# Error handlers
@app.errorhandler(404)
def not_found(e):
    return jsonify({'error': 'Endpoint not found', 'status': 'error'}), 404

@app.errorhandler(413)
def too_large(e):
    return jsonify({'error': 'File too large (max 50MB)', 'status': 'error'}), 413

@app.errorhandler(500)
def internal_error(e):
    return jsonify({'error': 'Internal server error', 'status': 'error'}), 500

if __name__ == '__main__':
    print("=" * 70)
    print("🔐 PhishGuard Pro - Multi-Threat Analysis Platform")
    print("=" * 70)
    print(f"📡 Server: http://localhost:5000")
    print(f"🌐 URL Detection: /api/analyze-url")
    print(f"🦠 Malware Analysis: /api/analyze-file")
    print(f"📱 APK Scanner: /api/analyze-apk")
    print("=" * 70)
    
    app.run(debug=True, host='0.0.0.0', port=5000)