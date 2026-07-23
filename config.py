import os
import secrets

# Load .env file if available
try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass  # python-dotenv not installed, rely on OS environment variables


class Config:
    """Application Configuration"""
    
    # Base Directory
    BASE_DIR = os.path.dirname(os.path.abspath(__file__))

    # Flask — SECRET_KEY MUST be set via environment variable in production
    SECRET_KEY = os.environ.get('SECRET_KEY')
    if not SECRET_KEY:
        print("[WARNING] SECRET_KEY not set! Generating a temporary key. Set SECRET_KEY in .env for production.")
        SECRET_KEY = secrets.token_hex(32)
    
    # MySQL Database
    DB_HOST = os.environ.get('DB_HOST', 'localhost')
    DB_PORT = os.environ.get('DB_PORT', '3306')
    DB_NAME = os.environ.get('DB_NAME', 'cyber_ids')
    DB_USER = os.environ.get('DB_USER', 'root')
    DB_PASS = os.environ.get('DB_PASS', '')
    
    # AI Model Paths
    MODELS_DIR = os.path.join(BASE_DIR, 'models')
    ISOLATION_FOREST_PATH = os.path.join(MODELS_DIR, 'isolation_forest.pkl')
    XGBOOST_PATH = os.path.join(MODELS_DIR, 'xgboost_model.pkl')
    SCALER_PATH = os.path.join(MODELS_DIR, 'scaler.pkl')
    
    # Monitoring Settings
    MONITORING_INTERFACE = os.environ.get('MONITORING_INTERFACE', 'any')
    PACKET_BATCH_SIZE = 100
    ANALYSIS_INTERVAL = 5  # seconds
    
    # Security
    MAX_LOGIN_ATTEMPTS = int(os.environ.get('MAX_LOGIN_ATTEMPTS', '5'))
    SESSION_TIMEOUT = int(os.environ.get('SESSION_TIMEOUT', '3600'))  # 1 hour in seconds
    
    # SOC Settings
    AUTO_BLOCK_THRESHOLD = 0.85  # Auto-block if threat confidence > 85%
    ALERT_LEVELS = {
        'critical': 0.9,
        'high': 0.75,
        'medium': 0.5,
        'low': 0.25
    }
    
    # Enterprise Network Monitor Settings
    NETWORK_MONITOR_AUTO_BLOCK = True          # Enable automatic IP blocking
    NETWORK_MONITOR_BLOCK_DURATION = 24        # Hours to block an IP
    THREAT_DETECTION_INTERVAL = 2              # Seconds between detection cycles
    MAX_CONNECTIONS_PER_IP = 100               # Rate limit threshold per IP
    BANDWIDTH_ALERT_THRESHOLD = 50000          # Bytes/sec to trigger bandwidth alert
    MONITOR_HISTORY_SIZE = 500                 # Max events to keep in memory
    AUTO_BLOCK_MIN_CONFIDENCE = 75             # Minimum confidence to auto-block (%)
