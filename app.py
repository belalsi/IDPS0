"""
AI-powered cyber intrusion detection and prevention system
AI-Powered Intrusion Detection & Prevention System
Main Flask Application
"""

import logging
import os
import secrets
import urllib.parse
from functools import wraps
from datetime import datetime, timedelta

from flask import Flask, render_template, request, redirect, url_for, session, jsonify, flash
import bcrypt as bcrypt_lib
import pymysql
import pymysql.cursors
from dbutils.pooled_db import PooledDB
import numpy as np
import joblib
import threading

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] %(name)s: %(message)s',
    datefmt='%Y-%m-%d %H:%M:%S'
)
logger = logging.getLogger('cyberidps')

from config import Config
from modules.payload_analyzer import PayloadAnalyzer
from modules.file_analyzer import FileAnalyzer
from modules.link_analyzer import LinkAnalyzer
from modules.network_analyzer import NetworkAnalyzer
from modules.soc_manager import SOCManager

# ============================================================
# Initialize Flask App
# ============================================================
app = Flask(__name__)
app.secret_key = Config.SECRET_KEY
app.permanent_session_lifetime = timedelta(seconds=Config.SESSION_TIMEOUT)

# ============================================================
# Initialize Modules
# ============================================================
payload_analyzer = PayloadAnalyzer()
file_analyzer = FileAnalyzer()
link_analyzer = LinkAnalyzer()
network_analyzer = NetworkAnalyzer()
soc_manager = SOCManager()

# ============================================================
# Brute Force Login Tracker
# ============================================================
# Tracks failed login attempts per IP: {ip: [timestamp1, timestamp2, ...]}
_login_fail_tracker = {}
_login_fail_lock = threading.Lock()
BRUTE_FORCE_THRESHOLD = 5      # Failed attempts to trigger alert
BRUTE_FORCE_WINDOW = 300       # Time window in seconds (5 minutes)
BRUTE_FORCE_BLOCKED_IPS = set()  # IPs already reported (prevent duplicates)

# ============================================================
# Werkzeug Log Filter - Suppress request logs for blocked IPs
# ============================================================
class _WerkzeugBlockedFilter(logging.Filter):
    """Suppress werkzeug INFO lines for IPs in BRUTE_FORCE_BLOCKED_IPS."""
    def filter(self, record):
        msg = record.getMessage()
        for ip in BRUTE_FORCE_BLOCKED_IPS:
            if ip in msg:
                return False          # drop this log line
        return True                   # keep everything else

logging.getLogger('werkzeug').addFilter(_WerkzeugBlockedFilter())

# ============================================================
# Load AI Models
# ============================================================
iso_model = None
xgb_model = None
scaler = None

def load_models():
    global iso_model, xgb_model, scaler
    try:
        if os.path.exists(Config.ISOLATION_FOREST_PATH):
            iso_model = joblib.load(Config.ISOLATION_FOREST_PATH)
        if os.path.exists(Config.XGBOOST_PATH):
            xgb_model = joblib.load(Config.XGBOOST_PATH)
        if os.path.exists(Config.SCALER_PATH):
            scaler = joblib.load(Config.SCALER_PATH)
        logger.info("AI Models loaded successfully")
    except Exception as e:
        logger.warning(f"Models not loaded: {e}")

load_models()

# ============================================================
# Wire Enterprise Threat Detection Engine
# ============================================================
def _db_callback(query, args=(), commit=False, **kwargs):
    """Database callback for the threat detection engine"""
    return query_db(query, args, commit=commit, **kwargs)


# ============================================================
# CSRF Protection
# ============================================================
def generate_csrf_token():
    """Generate a CSRF token and store in session."""
    if '_csrf_token' not in session:
        session['_csrf_token'] = secrets.token_hex(32)
    return session['_csrf_token']


def validate_csrf_token():
    """Validate CSRF token from form or header."""
    token = request.form.get('_csrf_token') or request.headers.get('X-CSRF-Token', '')
    if not token or token != session.get('_csrf_token'):
        return False
    return True

network_analyzer.set_db_callback(_db_callback)
network_analyzer.set_auto_block_callback(lambda ip, severity, confidence, threat_id: handle_auto_block(ip, severity, confidence, threat_id))
network_analyzer.set_models(iso_model, xgb_model, scaler)


def load_whitelist_from_db():
    """
    FIX #7 - Restore ai_whitelist from DB on startup.
    Reads all threats previously marked as false positives so that
    IPs whitelisted in past sessions are not flagged again after restart.
    """
    try:
        rows = query_db(
            "SELECT source_ip, response_action FROM threats "
            "WHERE status = 'false_positive' AND source_ip IS NOT NULL"
        )
        if rows:
            for row in rows:
                ip = row.get('source_ip', '')
                # response_action stores: "False Positive: <threat_type>"
                action = row.get('response_action', '') or ''
                threat_type = action.replace('False Positive: ', '').strip() or 'Unknown'
                if ip:
                    network_analyzer.add_false_positive(ip, threat_type)
            logger.info(f"[Whitelist] Restored {len(rows)} whitelist entries from DB")
    except Exception as e:
        logger.warning(f"[Whitelist] Could not restore whitelist from DB: {e}")


# NOTE: load_whitelist_from_db() is called during app startup AFTER
# query_db is fully initialised (see the if __name__ == '__main__' block below).

# ============================================================
# Database Helper
# ============================================================
db_pool = None

def get_db_pool():
    global db_pool
    if db_pool is None:
        try:
            db_pool = PooledDB(
                creator=pymysql,
                mincached=2,
                maxcached=10,
                maxconnections=20,
                blocking=True,
                host=Config.DB_HOST,
                port=int(Config.DB_PORT),
                database=Config.DB_NAME,
                user=Config.DB_USER,
                password=Config.DB_PASS,
                cursorclass=pymysql.cursors.DictCursor
            )
        except Exception as e:
            logger.error(f"Database pool creation error: {e}")
            return None
    return db_pool

def get_db():
    """Get MySQL database connection from pool"""
    pool = get_db_pool()
    if pool:
        try:
            return pool.connection()
        except Exception as e:
            logger.error(f"Database connection error: {e}")
            return None
    return None

def query_db(query, args=(), one=False, commit=False):
    """Execute a database query"""
    conn = get_db()
    if not conn:
        return None
    try:
        with conn.cursor() as cursor:
            cursor.execute(query, args)
            if commit:
                conn.commit()
                return cursor.lastrowid
            
            # For SELECT Queries
            rv = cursor.fetchall()
            return (rv[0] if rv else None) if one else rv
    except Exception as e:
        logger.error(f"Query error: {e}")
        logger.debug(f"Failed query: {query}")
        logger.debug(f"Args: {args}")
        if conn:
            conn.rollback()
        return None
    finally:
        if conn:
            conn.close()


# ============================================================
# Template Filters
# ============================================================
@app.template_filter('formatdatetime')
def format_datetime(value, fmt='%m/%d %H:%M'):
    if not value or value == '-':
        return "-"
    if isinstance(value, str):
        try:
            dt = datetime.fromisoformat(value.replace('Z', '').split('.')[0].replace(' ', 'T'))
            return dt.strftime(fmt)
        except Exception:
            return value
    if isinstance(value, datetime):
        return value.strftime(fmt)
    return value


# Make CSRF token available in all templates
app.jinja_env.globals['csrf_token'] = generate_csrf_token

# ============================================================
# Auth Decorator
# ============================================================
def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated_function


# ============================================================
# Routes - Authentication
# ============================================================
@app.before_request
def waf_middleware():
    """
    Web Application Firewall (WAF) - Layer 7 threat detection.
    Catches: SQLi, XSS, Command Injection, Web scanners (sqlmap, nikto, nmap NSE).

    FIX: Removed /login from WAF_EXCLUDED_PATHS.
    Previous bug: sqlmap on /login was completely invisible to the IDS.
    Solution: Smart login-aware WAF that checks URL params without blocking
    legitimate POST-based login attempts.
    """
    if request.path.startswith('/static/'):
        return None

    # ---- Early block for Brute Force flagged IPs (ALL requests) ----
    client_ip = request.remote_addr
    if client_ip in BRUTE_FORCE_BLOCKED_IPS:
        # Silent reject - log only every 500th rejection to prevent log flooding
        if not hasattr(app, '_bf_reject_count'):
            app._bf_reject_count = {}
        app._bf_reject_count[client_ip] = app._bf_reject_count.get(client_ip, 0) + 1
        count = app._bf_reject_count[client_ip]
        if count <= 1 or count % 500 == 0:
            logger.warning(f"[BRUTE-FORCE] Rejected {count} requests from {client_ip}")
        return '', 403

    # Only exclude the internal analysis API endpoints (admin tools)
    # NOTE: /login is NO LONGER excluded - sqlmap targets it specifically
    WAF_EXCLUDED_PATHS = ('/api/analyze_payload', '/api/analyze_url', '/api/analyze_file')
    if request.path in WAF_EXCLUDED_PATHS:
        return None

    # ---- Smart Login Protection ----
    # For /login POST with ONLY username+password (no extra params) → skip WAF.
    # This prevents blocking legitimate admin log-ins while still catching sqlmap
    # which sends payloads via GET or adds extra URL-encoded params.
    if request.path == '/login' and request.method == 'POST':
        # Legitimate login: only 'username', 'password', '_csrf_token' params
        all_keys = set(request.form.keys()) | set(request.args.keys())
        safe_keys = {'username', 'password', '_csrf_token', 'user', 'pass'}
        if all_keys.issubset(safe_keys):
            # Check that values themselves don't contain injection payloads
            combined = ' '.join(str(v) for v in list(request.form.values()) + list(request.args.values()))
            combined_upper = combined.upper()
            # Expanded sqlmap detection: check for ANY SQL injection indicators
            sql_indicators = [
                "'", '"', ';', '--', '/*', '*/', '()', 'SELECT', 'UNION',
                'INSERT', 'UPDATE', 'DELETE', 'DROP', ' OR ', ' AND ',
                'CONCAT', 'CHAR(', 'SLEEP(', 'BENCHMARK(', 'WAITFOR',
                '1=1', '1 =1', '1= 1', "' OR", "' AND", '%27', '%22',
            ]
            if len(combined) < 200 and not any(ind in combined or ind in combined_upper for ind in sql_indicators):
                return None   # Genuine login attempt - pass through

    # Gather payload from URL and Body
    payload_str = request.full_path
    if request.method in ('POST', 'PUT', 'PATCH'):
        try:
            if request.content_length and request.content_length < 50000:
                body = request.get_data(as_text=True)
                payload_str += f" | {body}"
        except Exception:
            pass

    # Decode URL encoding (sqlmap uses %20, %27, etc.)
    payload_str = urllib.parse.unquote(payload_str)

    # Analyze payload
    analysis = payload_analyzer.analyze(payload_str)

    if analysis.get('is_malicious'):
        ip = request.remote_addr

        # Determine threat type using PayloadAnalyzer's classification (which has priority logic)
        payload_type = analysis.get('payload_type', '')
        matches_str = str(analysis.get('matches', []))
        
        # Map PayloadAnalyzer types to WAF labels
        type_map = {
            'command_injection': ('Command Injection', 8),
            'sql_injection':     ('SQL Injection', 2),
            'xss':               ('XSS', 5),
            'web_scanner':       ('Web Vulnerability Scan', None),
        }
        
        threat_label, attack_type_id = type_map.get(payload_type, ('Web Vulnerability Scan', None))

        # Resolve attack_type_id for generic scanner
        if attack_type_id is None:
            row = query_db("SELECT id FROM attack_types WHERE name_en = 'Web Vulnerability Scan'", one=True)
            if row:
                attack_type_id = row['id']
            else:
                attack_type_id = query_db(
                    "INSERT INTO attack_types (name_en, name_ar, description_en, description_ar, severity, color_code, icon) VALUES (%s, %s, %s, %s, %s, %s, %s)",
                    ('Web Vulnerability Scan', 'Web Vulnerability Scan', 'Automated web vulnerability scanner', 'Automated web vulnerability scanner', 'critical', '#ff00ff', 'fa-spider'),
                    commit=True
                ) or 1

        # Log to payload_logs
        query_db(
            'INSERT INTO payload_logs (source_ip, payload_type, payload_content, risk_score, is_malicious, detection_details) VALUES (%s, %s, %s, %s, %s, %s)',
            (ip, analysis.get('payload_type', 'sql_injection'), payload_str[:500],
             analysis.get('risk_score', 95), 1, matches_str[:500]),
            commit=True
        )

        # Block + alert (skip localhost to avoid admin lockout during testing)
        if network_analyzer.is_monitoring and ip not in ('127.0.0.1', '::1', 'localhost'):
            first_match = analysis.get('matches', [threat_label])[0] if analysis.get('matches') else threat_label
            threat_id = query_db(
                '''INSERT INTO threats
                   (source_ip, attack_type_id, severity, confidence, detected_by, status, description, created_at)
                   VALUES (%s, %s, %s, %s, %s, %s, %s, NOW())''',
                (ip, attack_type_id, 'critical', 95.0, 'waf_layer7', 'active',
                 f'WAF Layer-7: {threat_label} detected on {request.path} - {first_match[:200]}'),
                commit=True
            )
            handle_auto_block(ip, 'critical', 95.0, threat_id)
            logger.warning(f"[WAF-L7] {threat_label} from {ip} on {request.path} - BLOCKED")
        elif ip not in ('127.0.0.1', '::1', 'localhost'):
            logger.warning(f"[WAF-L7] {threat_label} from {ip} on {request.path} (monitoring off - not blocked)")

        return jsonify({'error': f'Malicious payload detected by CyberIDS WAF: {threat_label}'}), 403

@app.route('/')
def index():
    if 'user_id' in session:
        return redirect(url_for('dashboard'))
    return redirect(url_for('login'))


@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        client_ip = request.remote_addr

        # ---- Immediate block for flagged Brute Force IPs ----
        if client_ip in BRUTE_FORCE_BLOCKED_IPS:
            return jsonify({'error': 'IP blocked'}), 403

        # ---- Quick rate check: reject if already over threshold ----
        if client_ip not in ('127.0.0.1', '::1', 'localhost'):
            now = datetime.now().timestamp()
            with _login_fail_lock:
                attempts = _login_fail_tracker.get(client_ip, [])
                recent = [t for t in attempts if now - t < BRUTE_FORCE_WINDOW]
                fail_count_now = len(recent)
            
            if fail_count_now >= BRUTE_FORCE_THRESHOLD:
                # Flag and block immediately
                if client_ip not in BRUTE_FORCE_BLOCKED_IPS:
                    BRUTE_FORCE_BLOCKED_IPS.add(client_ip)
                    logger.warning(f"[BRUTE-FORCE] ★ BLOCKED {client_ip} after {fail_count_now} failures")
                    # Suppress DoS false positive from Hydra's rapid SYN packets
                    try:
                        network_analyzer.threat_engine.ai_whitelist.setdefault(client_ip, set()).add('DoS/DDoS')
                    except Exception:
                        pass
                    threat_id = query_db(
                        '''INSERT INTO threats
                           (source_ip, attack_type_id, severity, confidence, detected_by, status, description, created_at)
                           VALUES (%s, %s, %s, %s, %s, %s, %s, NOW())''',
                        (client_ip, 6, 'high', 93.0, 'rule_based', 'active',
                         f'Brute Force: {fail_count_now} failed login attempts in {BRUTE_FORCE_WINDOW}s (Hydra/Medusa suspected)'),
                        commit=True
                    )
                    handle_auto_block(client_ip, 'high', 93.0, threat_id)
                return jsonify({'error': 'IP blocked'}), 403

        username = request.form.get('username', '').strip()
        password = request.form.get('password', '').strip()

        if not username or not password:
            flash('Please enter your username and password', 'error')
            return render_template('login.html')

        user = query_db('SELECT * FROM users WHERE username = %s AND is_active = 1', (username,), one=True)

        logger.info(f"[LOGIN] Attempt for username='{username}', user_found={user is not None}")
        if user:
            logger.info(f"[LOGIN] User details: id={user.get('id')}, role={user.get('role')}, hash_length={len(user.get('password_hash', ''))}")
            try:
                pw_check = bcrypt_lib.checkpw(password.encode('utf-8'), user['password_hash'].encode('utf-8'))
                logger.info(f"[LOGIN] Password check result: {pw_check}")
            except Exception as e:
                logger.error(f"[LOGIN] bcrypt error: {e}")
                pw_check = False
        else:
            pw_check = False
            logger.warning(f"[LOGIN] User '{username}' not found in database or inactive")

        if user and pw_check:
            session.permanent = True
            session['user_id'] = user['id']
            session['username'] = user['username']
            session['full_name'] = user['full_name']
            session['role'] = user['role']

            # Update last login
            query_db('UPDATE users SET last_login = CURRENT_TIMESTAMP, login_attempts = 0 WHERE id = %s',
                     (user['id'],), commit=True)

            return redirect(url_for('dashboard'))
        else:
            if user:
                query_db('UPDATE users SET login_attempts = login_attempts + 1 WHERE id = %s',
                         (user['id'],), commit=True)
            flash('Invalid username or password', 'error')

            # ---- Brute Force Detection ----
            client_ip = request.remote_addr
            if client_ip not in ('127.0.0.1', '::1', 'localhost'):
                now = datetime.now().timestamp()
                with _login_fail_lock:
                    if client_ip not in _login_fail_tracker:
                        _login_fail_tracker[client_ip] = []
                    # Add this failure and clean old entries
                    _login_fail_tracker[client_ip].append(now)
                    _login_fail_tracker[client_ip] = [
                        t for t in _login_fail_tracker[client_ip]
                        if now - t < BRUTE_FORCE_WINDOW
                    ]
                    fail_count = len(_login_fail_tracker[client_ip])

                if fail_count >= BRUTE_FORCE_THRESHOLD and client_ip not in BRUTE_FORCE_BLOCKED_IPS:
                    # Don't flag as Brute Force if IP already has a WAF threat (SQLi/XSS)
                    # sqlmap sends mix of clean + injected requests, triggering both
                    existing_waf = query_db(
                        '''SELECT id FROM threats WHERE source_ip = %s 
                           AND detected_by = 'waf_layer7'
                           AND created_at > NOW() - INTERVAL 5 MINUTE LIMIT 1''',
                        (client_ip,), one=True
                    )
                    if not existing_waf:
                        BRUTE_FORCE_BLOCKED_IPS.add(client_ip)
                        logger.warning(f"[BRUTE-FORCE] {fail_count} failed logins from {client_ip} in {BRUTE_FORCE_WINDOW}s - BLOCKED")
                        # Suppress DoS false positive
                        try:
                            network_analyzer.threat_engine.ai_whitelist.setdefault(client_ip, set()).add('DoS/DDoS')
                        except Exception:
                            pass

                        # Save threat to database
                        threat_id = query_db(
                            '''INSERT INTO threats
                               (source_ip, attack_type_id, severity, confidence, detected_by, status, description, created_at)
                               VALUES (%s, %s, %s, %s, %s, %s, %s, NOW())''',
                            (client_ip, 6, 'high', 93.0, 'rule_based', 'active',
                             f'Brute Force: {fail_count} failed login attempts in {BRUTE_FORCE_WINDOW}s (Hydra/Medusa suspected)'),
                            commit=True
                        )
                        handle_auto_block(client_ip, 'high', 93.0, threat_id)

    return render_template('login.html')


@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('login'))


# ============================================================
# Routes - Main Pages
# ============================================================
@app.route('/dashboard')
@login_required
def dashboard():
    # Get statistics
    stats = {
        'total_threats': query_db('SELECT COUNT(*) as count FROM threats', one=True),
        'blocked_ips': query_db('SELECT COUNT(*) as count FROM blocked_ips WHERE is_active = 1', one=True),
        'active_alerts': query_db("SELECT COUNT(*) as count FROM threats WHERE status = 'active'", one=True),
        'critical_threats': query_db("SELECT COUNT(*) as count FROM threats WHERE severity = 'critical'", one=True),
    }

    # Get recent threats
    recent_threats = query_db(
        '''SELECT t.*, at.name_ar as attack_name, at.name_en as attack_name_en, at.icon, at.color_code 
           FROM threats t 
           LEFT JOIN attack_types at ON t.attack_type_id = at.id 
           ORDER BY t.created_at DESC LIMIT 10'''
    )

    # Get attack type distribution
    attack_dist = query_db(
        '''SELECT at.name_en, at.name_ar, at.color_code, COUNT(t.id) as count 
           FROM attack_types at 
           LEFT JOIN threats t ON at.id = t.attack_type_id 
           GROUP BY at.id ORDER BY count DESC'''
    )

    # Get severity distribution
    severity_dist = query_db(
        '''SELECT severity, COUNT(*) as count FROM threats GROUP BY severity'''
    )

    # Monitoring status
    monitoring = network_analyzer.is_monitoring

    return render_template('dashboard.html',
                           stats=stats,
                           recent_threats=recent_threats or [],
                           attack_dist=attack_dist or [],
                           severity_dist=severity_dist or [],
                           monitoring=monitoring)


@app.route('/threats')
@login_required
def threats():
    severity_filter = request.args.get('severity', '')
    status_filter = request.args.get('status', '')

    query = '''SELECT t.*, at.name_ar as attack_name, at.name_en as attack_name_en, 
               at.icon, at.color_code 
               FROM threats t 
               LEFT JOIN attack_types at ON t.attack_type_id = at.id 
               WHERE 1=1'''
    params = []

    if severity_filter:
        query += ' AND t.severity = %s'
        params.append(severity_filter)
    if status_filter:
        query += ' AND t.status = %s'
        params.append(status_filter)

    query += ' ORDER BY t.created_at DESC LIMIT 100'

    all_threats = query_db(query, tuple(params))
    attack_types = query_db('SELECT * FROM attack_types')

    return render_template('threats.html',
                           threats=all_threats or [],
                           attack_types=attack_types or [],
                           severity_filter=severity_filter,
                           status_filter=status_filter)


@app.route('/analysis')
@login_required
def analysis():
    recent_payloads = query_db('SELECT * FROM payload_logs ORDER BY created_at DESC LIMIT 20')
    recent_links = query_db('SELECT * FROM link_scans ORDER BY created_at DESC LIMIT 20')
    return render_template('analysis.html',
                           recent_payloads=recent_payloads or [],
                           recent_links=recent_links or [])


@app.route('/soc')
@login_required
def soc():
    soc_data = soc_manager.get_dashboard_data(db_callback=query_db)
    incidents = query_db(
        '''SELECT si.*, t.source_ip, t.severity as threat_severity, at.name_en as attack_name_en
           FROM soc_incidents si 
           LEFT JOIN threats t ON si.threat_id = t.id 
           LEFT JOIN attack_types at ON t.attack_type_id = at.id
           ORDER BY si.created_at DESC LIMIT 20'''
    )
    return render_template('soc.html',
                           soc_data=soc_data,
                           incidents=incidents or [])


@app.route('/reports')
@login_required
def reports():
    valid_periods = {
        '7': ('Last 7 days', 7),
        '30': ('Last 30 days', 30),
        '90': ('Last 90 days', 90),
        'all': ('All time', None),
    }
    valid_severities = {'critical', 'high', 'medium', 'low'}
    valid_statuses = {'active', 'blocked', 'resolved', 'investigating'}

    period = request.args.get('period', '7')
    if period not in valid_periods:
        period = '7'

    severity_filter = request.args.get('severity', '').lower()
    if severity_filter not in valid_severities:
        severity_filter = ''

    status_filter = request.args.get('status', '').lower()
    if status_filter not in valid_statuses:
        status_filter = ''

    attack_type_filter = request.args.get('attack_type', '').strip()

    source_ip_filter = request.args.get('source_ip', '').strip()

    attack_types = query_db(
        '''SELECT MIN(id) as id, name_en, MAX(icon) as icon, MAX(color_code) as color_code
           FROM attack_types
           GROUP BY name_en
           ORDER BY name_en'''
    ) or []
    attack_type_names = {item['name_en'] for item in attack_types}
    if attack_type_filter and attack_type_filter not in attack_type_names:
        attack_type_filter = ''

    threat_where = ['1=1']
    threat_params = []
    period_label, period_days = valid_periods[period]

    if period_days:
        threat_where.append(f't.created_at >= DATE_SUB(NOW(), INTERVAL {period_days} DAY)')
    if severity_filter:
        threat_where.append('t.severity = %s')
        threat_params.append(severity_filter)
    if status_filter:
        threat_where.append('t.status = %s')
        threat_params.append(status_filter)
    if attack_type_filter:
        threat_where.append('at.name_en = %s')
        threat_params.append(attack_type_filter)
    if source_ip_filter:
        threat_where.append('t.source_ip LIKE %s')
        threat_params.append(f'%{source_ip_filter}%')

    threat_where_sql = ' AND '.join(threat_where)

    summary = {
        'threats': query_db(
            f'''SELECT COUNT(*) as count,
                       COALESCE(SUM(CASE WHEN t.status = 'blocked' THEN 1 ELSE 0 END), 0) as blocked_count,
                       COALESCE(SUM(CASE WHEN t.severity = 'critical' THEN 1 ELSE 0 END), 0) as critical_count,
                       COALESCE(AVG(t.confidence), 0) as avg_confidence,
                       COUNT(DISTINCT t.source_ip) as unique_sources
                FROM threats t
                LEFT JOIN attack_types at ON t.attack_type_id = at.id
                WHERE {threat_where_sql}''',
            tuple(threat_params), one=True
        ),
        'total_incidents': query_db(
            f'''SELECT COUNT(*) as count
                FROM soc_incidents si
                LEFT JOIN threats t ON si.threat_id = t.id
                LEFT JOIN attack_types at ON t.attack_type_id = at.id
                WHERE {threat_where_sql.replace('t.created_at', 'si.created_at')}''',
            tuple(threat_params), one=True
        ),
    }

    daily_threats = query_db(
        f'''SELECT DATE(t.created_at) as date, COUNT(*) as count
            FROM threats t
            LEFT JOIN attack_types at ON t.attack_type_id = at.id
            WHERE {threat_where_sql}
            GROUP BY DATE(t.created_at)
            ORDER BY date''',
        tuple(threat_params)
    )

    top_ips = query_db(
        f'''SELECT t.source_ip,
                   COUNT(*) as count,
                   CASE MIN(CASE t.severity
                        WHEN 'critical' THEN 1
                        WHEN 'high' THEN 2
                        WHEN 'medium' THEN 3
                        WHEN 'low' THEN 4
                        ELSE 5 END)
                        WHEN 1 THEN 'critical'
                        WHEN 2 THEN 'high'
                        WHEN 3 THEN 'medium'
                        WHEN 4 THEN 'low'
                        ELSE 'medium' END as max_severity
            FROM threats t
            LEFT JOIN attack_types at ON t.attack_type_id = at.id
            WHERE {threat_where_sql}
              AND t.source_ip IS NOT NULL
              AND t.source_ip <> ''
            GROUP BY t.source_ip
            ORDER BY count DESC
            LIMIT 10''',
        tuple(threat_params)
    )

    selected_attack_type = next(
        (item for item in attack_types if item['name_en'] == attack_type_filter),
        None
    )
    filter_summary = [period_label]
    if severity_filter:
        filter_summary.append(f'{severity_filter.title()} severity')
    if status_filter:
        filter_summary.append(f'{status_filter.title()} status')
    if selected_attack_type:
        filter_summary.append(selected_attack_type['name_en'])
    if source_ip_filter:
        filter_summary.append(f'Source IP contains {source_ip_filter}')

    return render_template('reports.html',
                           summary=summary,
                           daily_threats=daily_threats or [],
                           top_ips=top_ips or [],
                           attack_types=attack_types,
                           filters={
                               'period': period,
                               'severity': severity_filter,
                               'status': status_filter,
                               'attack_type': attack_type_filter,
                               'source_ip': source_ip_filter,
                           },
                           selected_attack_type=selected_attack_type,
                           filter_summary=' / '.join(filter_summary))


# ============================================================
# Network Monitor Page
# ============================================================
@app.route('/network_monitor')
@login_required
def network_monitor():
    """Enterprise Network Monitor page"""
    monitoring = network_analyzer.is_monitoring
    blocked_ips = query_db('SELECT * FROM blocked_ips WHERE is_active = 1 ORDER BY blocked_at DESC LIMIT 20')
    recent_threats = query_db(
        '''SELECT t.*, at.name_en as attack_name_en, at.icon, at.color_code
           FROM threats t
           LEFT JOIN attack_types at ON t.attack_type_id = at.id
           WHERE t.detected_by IN ('rule_based', 'ai_model', 'rate_based')
           ORDER BY t.created_at DESC LIMIT 30'''
    )
    return render_template('network_monitor.html',
                           monitoring=monitoring,
                           blocked_ips=blocked_ips or [],
                           recent_threats=recent_threats or [])


# ============================================================
# API Endpoints
# ============================================================
@app.route('/api/start_monitoring', methods=['POST'])
@login_required
def api_start_monitoring():
    result = network_analyzer.start_monitoring(
        interface=Config.MONITORING_INTERFACE,
        use_simulation=False
    )
    if result.get('status') == 'error':
        return jsonify(result), 500
    query_db("UPDATE system_config SET config_value = 'running' WHERE config_key = 'monitoring_status'",
             commit=True)
    return jsonify(result)


@app.route('/api/stop_monitoring', methods=['POST'])
@login_required
def api_stop_monitoring():
    result = network_analyzer.stop_monitoring()
    query_db("UPDATE system_config SET config_value = 'stopped' WHERE config_key = 'monitoring_status'",
             commit=True)
    return jsonify(result)


@app.route('/api/clear_threats', methods=['POST'])
@login_required
def api_clear_threats():
    """Clear all logged threats and associated incidents"""
    try:
        # Dependent tables first
        query_db("DELETE FROM blocked_ips", commit=True)
        query_db("DELETE FROM soc_incidents", commit=True)
        # Identify associated logs? If there are payload logs they don't have foreign keys to threats.
        query_db("DELETE FROM threats", commit=True)
        return jsonify({'status': 'success', 'message': 'Threats log cleared successfully'})
    except Exception as e:
        return jsonify({'status': 'error', 'message': str(e)}), 500


@app.route('/api/stats')
@login_required
def api_stats():
    """Real-time statistics endpoint"""
    net_stats = network_analyzer.get_stats()
    recent_flows = network_analyzer.get_recent_packets(20)

    # Flow-based AI analysis for recent flows
    analyzed_flows = []
    for flow in recent_flows[-5:]:
        analysis = {'packet': flow}
        if iso_model and scaler:
            try:
                features = network_analyzer.extract_features(flow)
                from modules.network_analyzer import FLOW_FEATURES
                feature_array = np.array([[features.get(f, 0) for f in FLOW_FEATURES]])
                scaled = scaler.transform(feature_array)
                anomaly = iso_model.predict(scaled)[0]
                analysis['is_anomaly'] = int(anomaly) == -1

                if xgb_model and analysis['is_anomaly']:
                    pred = xgb_model.predict(feature_array)[0]
                    proba = xgb_model.predict_proba(feature_array)[0]
                    attack_names = ['DoS/DDoS', 'Port Scan', 'Brute Force', 'Malware', 'Normal']
                    analysis['predicted_attack'] = attack_names[int(pred)] if int(pred) < len(attack_names) else 'Unknown'
                    analysis['confidence'] = float(max(proba)) * 100
            except Exception as e:
                analysis['error'] = str(e)

        analyzed_flows.append(analysis)

    return jsonify({
        'monitoring': network_analyzer.is_monitoring,
        'stats': net_stats,
        'recent_packets': recent_flows[-10:],
        'analyzed': analyzed_flows,
        'threats_count': query_db('SELECT COUNT(*) as count FROM threats', one=True),
        'active_alerts': query_db("SELECT COUNT(*) as count FROM threats WHERE status IN ('active','blocked')", one=True),
    })


def handle_auto_block(ip, severity, confidence, threat_id):
    """Auto-block high severity threats (SOAR Automation Rule)"""
    if severity == 'critical' or (severity == 'high' and confidence > 80):
        existing = query_db('SELECT * FROM blocked_ips WHERE ip_address = %s AND is_active = 1', (ip,), one=True)
        if not existing:
            query_db(
                '''INSERT INTO blocked_ips (ip_address, reason, blocked_by, threat_id, expires_at)
                   VALUES (%s, %s, %s, %s, %s)''',
                (ip, 'Automated SOAR Block - Critical Threat', 'system_auto', threat_id,
                 (datetime.now() + timedelta(hours=24)).strftime('%Y-%m-%d %H:%M:%S')),
                commit=True
            )
            # Update threat status
            query_db("UPDATE threats SET status = 'blocked', response_action = 'Auto-Blocked IP' WHERE id = %s",
                     (threat_id,), commit=True)
            
            # Record SOC incident
            query_db(
                '''INSERT INTO soc_incidents (threat_id, incident_title, incident_description, severity, status, assigned_to, assigned_role, response_actions)
                   VALUES (%s, %s, %s, %s, %s, %s, %s, %s)''',
                (threat_id, 'Automated Response: Critical Threat Blocked', 'The automated blocking rule was triggered successfully for the attacking source address.', 'critical', 'contained', 'System', 'manager', 'Auto-Block Critical Threats'),
                commit=True
            )


@app.route('/api/analyze_payload', methods=['POST'])
@login_required
def api_analyze_payload():
    """Analyze a text payload for injection attacks"""
    data = request.get_json() or {}
    payload = data.get('payload', request.form.get('payload', ''))

    if not payload:
        return jsonify({'error': 'No payload provided'}), 400

    result = payload_analyzer.analyze(payload)

    # Log to database
    if result['is_malicious']:
        query_db(
            '''INSERT INTO payload_logs (source_ip, payload_type, payload_content, risk_score, is_malicious, detection_details)
               VALUES (%s, %s, %s, %s, %s, %s)''',
            (request.remote_addr, result['payload_type'], payload[:500],
             result['risk_score'], 1, result['details']),
            commit=True
        )

        # Create threat record
        type_map = {'sql_injection': 2, 'xss': 5, 'command_injection': 8}
        attack_type_id = type_map.get(result['payload_type'], 2)
        severity = 'critical' if result['risk_score'] >= 75 else 'high' if result['risk_score'] >= 50 else 'medium'

        threat_id = query_db(
            '''INSERT INTO threats (source_ip, destination_ip, attack_type_id, severity, confidence, 
               description, status, detected_by)
               VALUES (%s, %s, %s, %s, %s, %s, %s, %s)''',
            (request.remote_addr, '10.0.0.1', attack_type_id, severity,
             result['risk_score'], result['details'], 'active', 'rule_based'),
            commit=True
        )
        
        # Trigger auto-block if applicable
        handle_auto_block(request.remote_addr, severity, result['risk_score'], threat_id)

    return jsonify(result)


@app.route('/api/analyze_url', methods=['POST'])
@login_required
def api_analyze_url():
    """Analyze a URL for phishing"""
    data = request.get_json() or {}
    url = data.get('url', request.form.get('url', ''))

    if not url:
        return jsonify({'error': 'No URL provided'}), 400

    result = link_analyzer.analyze(url)

    # Log to database
    query_db(
        '''INSERT INTO link_scans (url, domain, is_phishing, risk_score, scan_details)
           VALUES (%s, %s, %s, %s, %s)''',
        (url[:500], result.get('domain', ''), 1 if result['is_phishing'] else 0,
         result['risk_score'], result['scan_details']),
        commit=True
    )

    if result['is_phishing']:
        threat_id = query_db(
            '''INSERT INTO threats (source_ip, destination_ip, attack_type_id, severity, confidence,
               description, status, detected_by)
               VALUES (%s, %s, %s, %s, %s, %s, %s, %s)''',
            (request.remote_addr, '10.0.0.1', 4,
             'high' if result['risk_score'] >= 60 else 'medium',
             result['risk_score'], result['scan_details'], 'active', 'rule_based'),
            commit=True
        )
        
        # Trigger auto-block if applicable
        handle_auto_block(request.remote_addr, 'high' if result['risk_score'] >= 60 else 'medium', result['risk_score'], threat_id)

    return jsonify(result)


@app.route('/api/block_ip', methods=['POST'])
@login_required
def api_block_ip():
    """Block an IP address"""
    data = request.get_json() or {}
    ip = data.get('ip', '')
    reason = data.get('reason', 'Manual block by admin')
    threat_id = data.get('threat_id')

    if not ip:
        return jsonify({'error': 'No IP provided'}), 400

    # Check if already blocked
    existing = query_db('SELECT * FROM blocked_ips WHERE ip_address = %s AND is_active = 1', (ip,), one=True)
    if existing:
        return jsonify({'status': 'already_blocked', 'message': f'{ip} is already blocked'})

    query_db(
        '''INSERT INTO blocked_ips (ip_address, reason, blocked_by, threat_id, expires_at)
           VALUES (%s, %s, %s, %s, %s)''',
        (ip, reason, 'manual', threat_id,
         (datetime.now() + timedelta(hours=24)).strftime('%Y-%m-%d %H:%M:%S')),
        commit=True
    )

    # Update threat status
    if threat_id:
        query_db("UPDATE threats SET status = 'blocked', response_action = 'IP Blocked' WHERE id = %s",
                 (threat_id,), commit=True)

    return jsonify({'status': 'blocked', 'message': f'{ip} has been blocked successfully',
                    'ip': ip})


@app.route('/api/unblock_ip', methods=['POST'])
@login_required
def api_unblock_ip():
    """Unblock an IP address"""
    data = request.get_json() or {}
    ip = data.get('ip', '')

    if not ip:
        return jsonify({'error': 'No IP provided'}), 400

    query_db('UPDATE blocked_ips SET is_active = 0 WHERE ip_address = %s', (ip,), commit=True)
    return jsonify({'status': 'unblocked', 'message': f'{ip} has been unblocked'})


@app.route('/api/soc/false_positive', methods=['POST'])
@login_required
def api_soc_false_positive():
    """Mark an incident as a false positive and add to AI whitelist (persisted in DB)."""
    data = request.get_json() or {}
    incident_id = data.get('incident_id')
    ip = data.get('ip')
    threat_type = data.get('threat_type')

    if not incident_id or not ip or not threat_type:
        return jsonify({'error': 'Missing required fields'}), 400

    # 1. Update Incident Status
    query_db(
        "UPDATE soc_incidents SET status = 'closed', "
        "response_actions = 'Marked as False Positive' WHERE id = %s",
        (incident_id,), commit=True
    )

    # 2. Unblock IP if blocked
    query_db("UPDATE blocked_ips SET is_active = 0 WHERE ip_address = %s", (ip,), commit=True)

    # 3. Add to in-memory Engine Whitelist (immediate effect)
    network_analyzer.threat_engine.add_false_positive(ip, threat_type)

    # FIX #7 - Persist whitelist decision to DB so it survives Flask restarts.
    # We mark the associated threat as 'false_positive' and store the type in response_action.
    query_db(
        "UPDATE threats SET status = 'false_positive', "
        "response_action = %s "
        "WHERE source_ip = %s AND status = 'active' "
        "ORDER BY created_at DESC LIMIT 1",
        (f'False Positive: {threat_type}', ip), commit=True
    )

    logger.info(f"[Whitelist] IP {ip} whitelisted for '{threat_type}' by {session.get('username', 'unknown')}")
    return jsonify({'status': 'success', 'message': f'IP {ip} has been whitelisted for {threat_type}'})


@app.route('/api/alerts')
@login_required
def api_alerts():
    """Get active alerts for notification panel"""
    alerts = query_db(
        '''SELECT t.id, t.source_ip, t.severity, t.confidence, t.description, 
           t.status, t.created_at,
           at.name_ar as attack_name, at.name_en as attack_name_en, 
           at.icon, at.color_code
           FROM threats t 
           LEFT JOIN attack_types at ON t.attack_type_id = at.id 
           WHERE t.status IN ('active', 'investigating', 'blocked')
           ORDER BY t.created_at DESC LIMIT 20'''
    )
    
    result = []
    if alerts:
        severity_ar = {'critical': 'Critical', 'high': 'High', 'medium': 'Medium', 'low': 'Low'}
        for alert in alerts:
            # Calculate time ago
            time_ago = ''
            if alert.get('created_at'):
                # SQLite returns string for datetime
                if isinstance(alert['created_at'], str):
                    try:
                        created_at = datetime.fromisoformat(alert['created_at'].replace(' ', 'T'))
                    except (ValueError, TypeError):
                        created_at = datetime.now()
                else:
                    created_at = alert['created_at']
                
                diff = datetime.now() - created_at
                if diff.days > 0:
                    time_ago = f'{diff.days} days ago'
                elif diff.seconds >= 3600:
                    time_ago = f'{diff.seconds // 3600} hours ago'
                elif diff.seconds >= 60:
                    time_ago = f'{diff.seconds // 60} mins ago'
                else:
                    time_ago = 'Just now'
                alert['created_at'] = created_at.isoformat()
            
            alert['severity_ar'] = severity_ar.get(alert.get('severity', ''), alert.get('severity', ''))
            alert['time_ago'] = time_ago
            result.append(alert)
    
    return jsonify({'alerts': result, 'count': len(result)})


@app.route('/api/threat_details/<int:threat_id>')
@login_required
def api_threat_details(threat_id):
    """Get detailed threat information"""
    threat = query_db(
        '''SELECT t.*, at.name_ar as attack_name, at.name_en as attack_name_en,
           at.description_ar, at.description_en, at.icon, at.color_code
           FROM threats t
           LEFT JOIN attack_types at ON t.attack_type_id = at.id
           WHERE t.id = %s''',
        (threat_id,), one=True
    )
    if not threat:
        return jsonify({'error': 'Threat not found'}), 404

    # Convert datetime objects to strings
    for key, val in threat.items():
        if isinstance(val, datetime):
            threat[key] = val.isoformat()

    return jsonify(threat)


# ============================================================
# Network Monitor API Endpoints
# ============================================================
@app.route('/api/network_monitor/stats')
@login_required
def api_network_monitor_stats():
    """Comprehensive real-time network monitor statistics"""
    engine = network_analyzer.threat_engine
    summary = engine.get_summary()
    net_stats = network_analyzer.get_stats()
    recent_packets = network_analyzer.get_recent_packets(20)
    detection_events = engine.get_detection_events(30)
    auto_blocks = engine.get_auto_block_log(20)
    bandwidth = engine.get_bandwidth_history()
    top_talkers = engine.get_top_talkers(10)
    
    # Get blocked IPs from database
    blocked_ips = query_db('SELECT * FROM blocked_ips WHERE is_active = 1 ORDER BY blocked_at DESC LIMIT 20')
    blocked_list = []
    if blocked_ips:
        for b in blocked_ips:
            item = dict(b)
            for k, v in item.items():
                if isinstance(v, datetime) or (isinstance(v, str) and '-' in v and ':' in v):
                     # Handle both objects and strings for SQLite
                     pass
            blocked_list.append(item)

    return jsonify({
        'monitoring': network_analyzer.is_monitoring,
        'stats': net_stats,
        'summary': summary,
        'recent_packets': recent_packets,
        'detection_events': detection_events,
        'auto_blocks': auto_blocks,
        'bandwidth_history': bandwidth,
        'top_talkers': top_talkers,
        'blocked_ips': blocked_list,
        'threats_count': query_db('SELECT COUNT(*) as count FROM threats', one=True),
        'active_alerts': query_db("SELECT COUNT(*) as count FROM threats WHERE status IN ('active','blocked')", one=True),
    })


@app.route('/api/network_monitor/events')
@login_required
def api_network_monitor_events():
    """Get recent auto-block and detection events"""
    engine = network_analyzer.threat_engine
    return jsonify({
        'detection_events': engine.get_detection_events(50),
        'auto_blocks': engine.get_auto_block_log(30),
        'top_talkers': engine.get_top_talkers(10),
    })


# ============================================================
# File Analysis API Endpoint
# ============================================================
@app.route('/api/analyze_file', methods=['POST'])
@login_required
def api_analyze_file():
    """Analyze an uploaded file for malware indicators"""
    if 'file' not in request.files:
        return jsonify({'error': 'No file provided'}), 400

    uploaded = request.files['file']
    if uploaded.filename == '':
        return jsonify({'error': 'No file selected'}), 400

    # Read first 16 bytes for signature analysis
    file_header = uploaded.read(16)
    uploaded.seek(0)
    file_size = len(uploaded.read())
    uploaded.seek(0)

    result = file_analyzer.analyze(
        filename=uploaded.filename,
        file_size=file_size,
        mime_type=uploaded.content_type or '',
        file_header=file_header
    )

    # Log to database
    query_db(
        '''INSERT INTO file_scans (filename, file_extension, file_size, mime_type, is_malicious, risk_score, scan_details, scanned_by)
           VALUES (%s, %s, %s, %s, %s, %s, %s, %s)''',
        (uploaded.filename, result.get('file_extension', ''), file_size,
         uploaded.content_type or '', 1 if result['is_malicious'] else 0,
         result['risk_score'], result['scan_details'], session.get('username', 'system')),
        commit=True
    )

    return jsonify(result)


# ============================================================
# Run Application
# ============================================================
if __name__ == '__main__':
    logger.info("=" * 60)
    logger.info("  AI-Powered Intrusion Detection & Prevention System")
    logger.info("  Security monitoring, detection, reporting, and response")
    logger.info("=" * 60)
    logger.info(f"Server: http://localhost:5000")
    logger.info(f"Dashboard: http://localhost:5000/dashboard")

    # FIX: Restore whitelist HERE - query_db is now fully defined
    try:
        load_whitelist_from_db()
    except Exception as e:
        logger.warning(f"[Whitelist] Startup restore skipped: {e}")

    # Disable debug mode for security in production-like environments
    app.run(debug=False, host='0.0.0.0', port=5000)
