"""
وحدة تحليل الشبكة المؤسسية - Enterprise Network Analyzer Module
Flow-Based Analysis with NFStream DPI + AI Detection

Architecture:
  Layer 1 (PayloadAnalyzer): SQL Injection, XSS, Command Injection → regex on HTTP content
  Layer 2 (This module):     DoS/DDoS, Port Scan, Brute Force, Malware → AI on flow features
  Layer 3 (DPI):             Known apps (YouTube, Discord, etc.) → auto-whitelist
"""

import re
import random
import time
import threading
import subprocess
import platform
import logging
from datetime import datetime
from collections import deque, defaultdict

logger = logging.getLogger('cyberidps.network')

try:
    # nfstream is optional — primarily for Linux/macOS DPI flow analysis.
    # On Windows, PyShark is used instead (see _capture_live_pyshark).
    # The IDE warning "Cannot find module 'nfstream'" is expected and harmless.
    from nfstream import NFStreamer  # type: ignore[import-untyped]
    NFSTREAM_AVAILABLE = True
except ImportError:
    NFSTREAM_AVAILABLE = False  # Falls back to PyShark automatically

try:
    import pyshark
    PYSHARK_AVAILABLE = True
except ImportError:
    PYSHARK_AVAILABLE = False

try:
    # Phase-3: Import Scapy with pathlib monkeypatch to bypass Windows cache PermissionError.
    # The .cache/scapy directory may have locked ACLs when first created as Admin.
    from pathlib import Path as _Path
    _orig_exists = _Path.exists
    def _safe_exists(self, **kw):
        try:
            return _orig_exists(self, **kw)
        except (PermissionError, OSError):
            return False
    _Path.exists = _safe_exists
    try:
        from scapy.layers.inet import IP as _ScapyIP, TCP as _ScapyTCP
        from scapy.layers.inet import UDP as _ScapyUDP, ICMP as _ScapyICMP
        from scapy.sendrecv import AsyncSniffer as _ScapyAsyncSniffer
        IP, TCP, UDP, ICMP, AsyncSniffer = _ScapyIP, _ScapyTCP, _ScapyUDP, _ScapyICMP, _ScapyAsyncSniffer
        SCAPY_AVAILABLE = True
    finally:
        _Path.exists = _orig_exists   # Always restore
    del _Path, _orig_exists, _safe_exists
    del _ScapyIP, _ScapyTCP, _ScapyUDP, _ScapyICMP, _ScapyAsyncSniffer
except (ImportError, Exception):
    SCAPY_AVAILABLE = False


# ============================================================
# DPI Whitelists — Known Safe Applications and Categories
# ============================================================
SAFE_APPLICATIONS = {
    # Google
    'TLS.YouTube', 'TLS.Google', 'TLS.GoogleServices', 'TLS.Gmail',
    'TLS.GoogleDocs', 'TLS.GoogleMaps', 'TLS.GoogleDrive',
    'HTTP.Google', 'QUIC.Google', 'QUIC.YouTube',
    # Microsoft
    'TLS.Microsoft', 'TLS.Microsoft365', 'TLS.Office365', 'TLS.Teams',
    'TLS.OneDrive', 'TLS.WindowsUpdate', 'TLS.Outlook',
    # Social
    'TLS.Facebook', 'TLS.Instagram', 'TLS.Twitter', 'TLS.WhatsApp',
    'TLS.Telegram', 'TLS.LinkedIn', 'TLS.Reddit', 'TLS.TikTok',
    'TLS.Pinterest', 'TLS.Snapchat',
    'QUIC.Facebook',
    # Entertainment
    'TLS.Netflix', 'TLS.Spotify', 'TLS.Twitch', 'TLS.Disney',
    'TLS.AppleTV', 'TLS.AmazonVideo',
    # Productivity
    'TLS.Slack', 'TLS.Zoom', 'TLS.Discord', 'TLS.GitHub',
    # Cloud/CDN
    'TLS.Amazon', 'TLS.AmazonAWS', 'TLS.Cloudflare', 'TLS.Akamai',
    'TLS.Fastly', 'TLS.GoogleCloud', 'TLS.Azure',
    # Apple
    'TLS.Apple', 'TLS.iCloud', 'TLS.AppleiTunes',
    # Gaming
    'TLS.Steam', 'TLS.PlayStation', 'TLS.Xbox',
    # System Services
    'DNS', 'NTP', 'DHCP', 'MDNS', 'SSDP', 'LLMNR', 'NetBIOS',
    'STUN', 'DTLS',
}

SAFE_CATEGORIES = {
    'Web', 'Media', 'Cloud', 'Collaborative', 'SoftwareUpdate',
    'Music', 'Video', 'Game', 'Productivity', 'Chat',
    'Email', 'DataTransfer', 'System', 'Network',
}

# ============================================================
# Flow Features for AI Model (must match train_models.py)
# FIX #5 — syn_ratio replaces src_port (was random noise during training)
# ============================================================
FLOW_FEATURES = [
    'bidirectional_duration_ms',
    'bidirectional_packets',
    'bidirectional_bytes',
    'src2dst_bytes',
    'dst2src_bytes',
    'bidirectional_mean_ps',
    'bidirectional_stddev_ps',
    'bidirectional_max_ps',
    'bidirectional_min_ps',
    'bidirectional_mean_piat_ms',
    'bidirectional_stddev_piat_ms',
    'bidirectional_syn_packets',
    'bidirectional_rst_packets',
    'bidirectional_fin_packets',
    'bidirectional_psh_packets',
    'bidirectional_ack_packets',
    'syn_ratio',   # FIX #5: replaces src_port — SYN pkt ratio (0.0 – 1.0)
    'dst_port',
    'protocol',
    'bytes_ratio',
]

# Flow AI class names (must match train_models.py)
FLOW_ATTACK_NAMES = ['DoS/DDoS', 'Port Scan', 'Brute Force', 'Malware', 'Normal']

# ============================================================
# FIX #1 — Per-threat confidence thresholds (replaces single 97% threshold)
# Raised DoS from 72% → 80%: new TCP connections start with SYN and can
# look like SYN-flood to the model when the flow has too few packets.
# ============================================================
THREAT_CONFIDENCE_THRESHOLDS = {
    'DoS/DDoS':    80.0,   # Raised: early TCP SYN causes false positives at 72%
    'Port Scan':   91.0,   # High threshold to reduce false positives
    'Brute Force': 75.0,   # Common attack, moderate threshold
    'Malware':     95.0,   # Raised to 95% to reduce false positives
    'Unknown':     82.0,   # Unclassified threats require more confidence
}
# Minimum packets required before classifying as DoS (avoids SYN false positives)
DOS_MIN_PACKETS = 10
# Confidence boost applied when the src_ip is in the OSINT blacklist
OSINT_CONFIDENCE_BOOST = 12.0
# Elevated threshold for trusted applications (replaces full ignore)
TRUSTED_APP_CONFIDENCE_THRESHOLD = 88.0

# ============================================================
# Well-Known Ports — Behavioral filter (NOT a blanket skip)
# ============================================================
WELL_KNOWN_SAFE_PORTS = {
    443,   # HTTPS / QUIC
    80,    # HTTP
    53,    # DNS
    123,   # NTP
    993,   # IMAPS
    995,   # POP3S
    587,   # SMTP Submission
    465,   # SMTPS
    8443,  # Alt HTTPS
    8080,  # Alt HTTP
    5353,  # mDNS
    1900,  # SSDP/UPnP
    67, 68,  # DHCP
    137, 138, 139,  # NetBIOS
    5228, 5229, 5230,  # Google Play Services
    3478, 3479,  # STUN
}

# Thresholds for volumetric anomalies on well-known ports
NORMAL_FLOW_THRESHOLDS = {
    'max_packets_for_browsing': 5000,
    'max_bytes_for_browsing': 20000000,
    'min_duration_for_dos_ms': 100,
    'min_packets_for_analysis': 1,
}


def _is_behaviorally_suspicious_on_safe_port(flow_data):
    """
    FIX #3 — Behavioral analysis for traffic to well-known ports.
    Detects Slowloris, SYN Flood, HTTP/2 Rapid Reset, DNS Tunneling
    even when the destination port is normally trusted.
    Returns True if the flow shows attack-like behaviour.
    """
    dur_ms  = flow_data.get('bidirectional_duration_ms', 1) or 1
    pkts    = flow_data.get('bidirectional_packets', 0)
    syn     = flow_data.get('bidirectional_syn_packets', 0)
    rst     = flow_data.get('bidirectional_rst_packets', 0)
    total_b = flow_data.get('bidirectional_bytes', 0)
    dst_port= flow_data.get('dst_port', 0)

    # Slowloris / slow-rate DoS: long connection, very few packets
    if dur_ms > 25000 and pkts < 8:
        return True

    # SYN Flood: SYN packets make up > 75% of flow
    if pkts >= 4 and syn / pkts > 0.75:
        return True

    # Port Scan via RST replies: many resets in short time
    if rst >= 4 and dur_ms < 3000:
        return True

    # DNS Tunneling: abnormally large DNS payload (>512B is suspicious)
    if dst_port == 53 and total_b > 600:
        return True

    # HTTPS C2 beacon: tiny periodic flow, not matching normal browsing
    if dst_port in (443, 8443) and pkts < 5 and total_b < 300 and dur_ms > 5000:
        return True

    # Volumetric: high PPS burst
    pps = pkts / dur_ms * 1000
    if pps > 5000:
        return True

    # Standard byte/packet volume checks
    if pkts > NORMAL_FLOW_THRESHOLDS['max_packets_for_browsing']:
        return True
    if total_b > NORMAL_FLOW_THRESHOLDS['max_bytes_for_browsing']:
        return True

    return False


class ThreatDetectionEngine:
    """
    Enterprise Threat Detection Engine — Flow-Based
    Analyzes network flows using AI models + DPI whitelisting.
    """

    ATTACK_TYPE_MAP = {
        'DoS/DDoS': 1,
        'SQL Injection': 2,
        'Port Scan': 3,
        'Phishing': 4,
        'XSS': 5,
        'Brute Force': 6,
        'Malware': 7,
        'Command Injection': 8,
    }

    SEVERITY_ORDER = {'critical': 4, 'high': 3, 'medium': 2, 'low': 1}

    def __init__(self, db_callback=None, auto_block_callback=None):
        self.is_active = False
        self.db_callback = db_callback
        self.auto_block_callback = auto_block_callback
        self.iso_model = None
        self.xgb_model = None
        self.scaler = None
        self.detection_events = deque(maxlen=200)
        self.auto_block_log = deque(maxlen=100)
        self.connection_tracker = defaultdict(lambda: {
            'count': 0, 'bytes': 0, 'last_seen': None, 'threats': 0,
        })
        self.bandwidth_history = deque(maxlen=60)
        self._bytes_window = 0
        self._packets_window = 0
        self._flows_window = 0
        self._lock = threading.Lock()
        self.ai_whitelist = defaultdict(set)

        # ---- Port Scan Rate-Based Detector ----
        # Tracks distinct dst_ports probed per src_ip within a sliding window.
        # Key: src_ip  →  {'ports': set(), 'first_seen': timestamp, 'dst_ip': str}
        self._scan_tracker = defaultdict(lambda: {
            'ports': set(), 'first_seen': time.time(), 'dst_ip': ''
        })
        self.PORT_SCAN_WINDOW_SEC  = 30
        self.PORT_SCAN_HIGH_THR    = 15
        # Lowered from 5 → 3: fire alert faster (3 distinct ports = clear intent)
        self.PORT_SCAN_MEDIUM_THR  = 3
        self._scan_whitelist_ports = {80, 443, 53, 137, 138, 139, 445, 5353}
        # IPs already reported this window — prevents re-firing per packet
        self._reported_scan_ips = set()

        # ---- SYN Flood Rate-Based Detector ----
        # Tracks SYN packet count per (src_ip, dst_ip) in a sliding window.
        # hping3 --flood sends SYN with incrementing src_port, making each packet
        # a different flow — the AI never sees them. This detector aggregates all
        # SYN packets from one src_ip to one dst_ip regardless of src_port.
        # Key: (src_ip, dst_ip) → {'count': int, 'window_start': float}
        self._syn_tracker  = defaultdict(lambda: {'count': 0, 'window_start': time.time()})
        self.SYN_WINDOW_SEC    = 5      # Measurement window (count SYNs per 5s)
        self.SYN_MEDIUM_THR    = 200    # ≥200 SYN/5s → medium severity
        self.SYN_CRITICAL_THR  = 1000   # ≥1000 SYN/5s → critical
        self.SYN_COOLDOWN_SEC  = 60     # Don't re-alert same pair within 60s
        # Dict: (src_ip, dst_ip) → last_alert_timestamp (independent of window)
        self._reported_syn_pairs = {}   # Changed from set to timestamp dict

        # OSINT Threat Intel
        self.osint_blacklist = {
            '184.29.246.127': 'known_botnet',
            '34.54.84.110':   'malware_c2',
            '45.22.19.88':    'tor_exit_node',
        }

    def add_false_positive(self, ip, threat_type):
        """SOC Feedback: whitelist an IP for a specific threat type."""
        with self._lock:
            if threat_type == 'Unknown':
                threat_type = 'DoS/DDoS'
            self.ai_whitelist[ip].add(threat_type)

    def set_models(self, iso_model, xgb_model, scaler):
        """Set AI models for flow-based detection."""
        self.iso_model = iso_model
        self.xgb_model = xgb_model
        self.scaler = scaler

    # ================================================================
    # Port Scan Rate-Based Detector
    # ================================================================
    def check_port_scan(self, src_ip, dst_ip, dst_port):
        """
        Rate-based Port Scan detector — works at the PACKET level.
        Fires AT MOST ONCE per src_ip per time window to prevent blocking loops.
        """
        if not self.is_active:
            return None

        if 'Port Scan' in self.ai_whitelist.get(src_ip, set()):
            return None

        if dst_port in self._scan_whitelist_ports:
            return None

        now = time.time()

        with self._lock:
            tracker = self._scan_tracker[src_ip]

            # Reset window if expired — also clears the reported flag
            if now - tracker['first_seen'] > self.PORT_SCAN_WINDOW_SEC:
                tracker['ports'] = set()
                tracker['first_seen'] = now
                self._reported_scan_ips.discard(src_ip)  # allow re-reporting

            tracker['ports'].add(dst_port)
            tracker['dst_ip'] = dst_ip
            port_count = len(tracker['ports'])

        if port_count < self.PORT_SCAN_MEDIUM_THR:
            return None

        # ---- Fire ONLY ONCE per IP per window ----
        if src_ip in self._reported_scan_ips:
            return None  # Already reported — do NOT re-block or re-alert

        if port_count >= self.PORT_SCAN_HIGH_THR:
            # HIGH scan (15+ distinct ports): very high confidence
            confidence = min(95.0 + (port_count - self.PORT_SCAN_HIGH_THR) * 0.5, 99.0)
            severity   = 'critical'
        else:
            # MEDIUM scan (3-14 ports): minimum 91% confidence
            confidence = min(91.0 + port_count * 0.5, 94.0)
            severity   = 'high'

        # Mark as reported BEFORE returning to prevent race condition
        with self._lock:
            self._reported_scan_ips.add(src_ip)

        description = (
            f'Port Scan detected: {src_ip} probed {port_count} distinct ports '
            f'on {dst_ip} within {self.PORT_SCAN_WINDOW_SEC}s '
            f'(nmap / stealth scan suspected)'
        )

        result = {
            'timestamp':   datetime.now().isoformat(),
            'src_ip':      src_ip,
            'dst_ip':      dst_ip,
            'protocol':    'TCP',
            'dst_port':    dst_port,
            'packet_size': 0,
            'threat_type': 'Port Scan',
            'confidence':  round(confidence, 2),
            'severity':    severity,
            'detected_by': 'rate_based',
            'description': description,
            'flow_info':   f'Distinct ports probed: {port_count} in {self.PORT_SCAN_WINDOW_SEC}s',
        }

        # Process detection (DB save + auto-block) in a BACKGROUND thread
        # to avoid blocking the PyShark packet capture thread
        threading.Thread(
            target=self._process_detection,
            args=(result,),
            daemon=True
        ).start()

        return result

    # ================================================================
    # SYN Flood Rate-Based Detector
    # ================================================================
    def check_syn_flood(self, src_ip, dst_ip, dst_port):
        """
        Rate-based SYN Flood detector — works at PACKET level.

        hping3 -S --flood uses incrementing src_ports, so each packet
        becomes a separate flow and the AI never accumulates enough data.
        This detector counts ALL SYN packets from one src to one dst
        within a 5-second window, regardless of src_port.

        KEY DISTINCTION from Port Scan:
          Port Scan  = SYN to MANY DIFFERENT dst_ports  (nmap -sS)
          SYN Flood  = SYN to ONE port at HIGH RATE     (hping3 --flood)

        If the src_ip is probing many distinct dst_ports → Port Scan, skip here.
        If the src_ip hammers one dst_ip with massive SYN count → SYN Flood.

        Returns threat result dict or None (fires ONCE per window per pair).
        """
        if not self.is_active:
            return None

        if 'DoS/DDoS' in self.ai_whitelist.get(src_ip, set()):
            return None

        # ---- Skip DoS for IPs already flagged by WAF (SQLi/XSS/Brute Force) ----
        # Application-layer attacks (sqlmap, hydra) produce many rapid HTTP requests
        # which appear as high SYN rates. This is a side effect, not a real DoS.
        try:
            from app import BRUTE_FORCE_BLOCKED_IPS
            if src_ip in BRUTE_FORCE_BLOCKED_IPS:
                return None
        except ImportError:
            pass

        # ---- Critical Guard: distinguish SYN Flood from Port Scan ----
        # If this src_ip is already classified as a Port Scanner (probing
        # many distinct ports), its SYN volume is expected — skip flood alert.
        with self._lock:
            scan_info = self._scan_tracker.get(src_ip)
            if scan_info:
                distinct_ports = len(scan_info.get('ports', set()))
                # Port scanners probe 5+ ports; floods concentrate on 1-3 ports
                if distinct_ports >= self.PORT_SCAN_MEDIUM_THR:
                    return None   # It's a Port Scan, NOT a SYN Flood

        pair = (src_ip, dst_ip)
        now  = time.time()

        # ---- 60-second cooldown: prevents re-alerting every 5s during flood ----
        last_alert = self._reported_syn_pairs.get(pair, 0)
        if now - last_alert < self.SYN_COOLDOWN_SEC:
            # Still in cooldown — just keep counting but don't alert again
            with self._lock:
                self._syn_tracker[pair]['count'] += 1
            return None

        with self._lock:
            entry = self._syn_tracker[pair]

            # Reset measurement window (but NOT the cooldown)
            if now - entry['window_start'] > self.SYN_WINDOW_SEC:
                entry['count'] = 0
                entry['window_start'] = now
                # Do NOT discard from _reported_syn_pairs here — cooldown is separate

            entry['count'] += 1
            count = entry['count']

        # Below threshold — normal TCP handshakes
        if count < self.SYN_MEDIUM_THR:
            return None

        # Already in cooldown (race check after slow path)
        if pair in self._reported_syn_pairs:
            if now - self._reported_syn_pairs[pair] < self.SYN_COOLDOWN_SEC:
                return None

        # Classify severity by count
        # NOTE: auto-block fires at confidence >= 90%, so all tiers are above that.
        if count >= self.SYN_CRITICAL_THR:
            severity   = 'critical'
            confidence = 97.0
        elif count >= self.SYN_MEDIUM_THR * 2:   # ≥ 400 SYN/5s
            severity   = 'high'
            confidence = 93.0
        else:                                      # ≥ 200 SYN/5s
            severity   = 'high'                   # Elevated from medium: triggers auto-block
            confidence = 91.0

        # Record alert timestamp for 60-second cooldown
        self._reported_syn_pairs[pair] = now

        rate = count / self.SYN_WINDOW_SEC
        result = {
            'timestamp':   datetime.now().isoformat(),
            'src_ip':      src_ip,
            'dst_ip':      dst_ip,
            'protocol':    'TCP',
            'dst_port':    dst_port,
            'packet_size': 0,
            'threat_type': 'DoS/DDoS',
            'confidence':  confidence,
            'severity':    severity,
            'detected_by': 'rate_based',
            'description': (
                f'SYN Flood: {src_ip} → {dst_ip}:{dst_port} '
                f'({int(rate)} SYN/sec, {count} packets in {self.SYN_WINDOW_SEC}s). '
                f'Likely hping3/scapy flood.'
            ),
            'flow_info': f'SYN count: {count} in {self.SYN_WINDOW_SEC}s',
        }

        # Run in background to avoid freezing PyShark capture thread
        threading.Thread(
            target=self._process_detection,
            args=(result,),
            daemon=True
        ).start()

        return result

    # ================================================================
    # Core Analysis: Flow-Based
    # ================================================================
    def analyze_flow(self, flow_data):
        """
        Analyze a single network flow for threats.
        Returns detection result dict or None if clean.

        flow_data should contain NFStream-compatible fields or equivalent.
        """
        if not self.is_active:
            return None

        src_ip = flow_data.get('src_ip', 'unknown')
        result = None

        # Track connection
        with self._lock:
            tracker = self.connection_tracker[src_ip]
            tracker['count'] += 1
            tracker['bytes'] += flow_data.get('bidirectional_bytes', 0)
            tracker['last_seen'] = datetime.now().isoformat()
            self._bytes_window += flow_data.get('bidirectional_bytes', 0)
            self._packets_window += flow_data.get('bidirectional_packets', 0)
            self._flows_window += 1

        # ---- Step 1: FIX #2 — DPI Whitelist: elevated threshold, not full ignore ----
        app_name = flow_data.get('application_name', '')
        app_category = flow_data.get('application_category_name', '')
        is_trusted_app = app_name in SAFE_APPLICATIONS or app_category in SAFE_CATEGORIES
        # NOTE: We no longer return None here — trusted apps still pass through AI,
        # but require a higher confidence score to be flagged (see Step 6).
        # This allows detection of DNS tunneling, HTTPS C2, and CloudFront abuse.

        # ---- Step 2: FIX #3 — Well-Known Port Behavioral Filter ----
        dst_port = flow_data.get('dst_port', 0)
        pkts = flow_data.get('bidirectional_packets', 0)
        total_bytes = flow_data.get('bidirectional_bytes', 0)
        duration_ms = flow_data.get('bidirectional_duration_ms', 0)

        if dst_port in WELL_KNOWN_SAFE_PORTS:
            # Use behavioral analysis instead of simple volume thresholds
            if not _is_behaviorally_suspicious_on_safe_port(flow_data):
                # Traffic to a safe port with no behavioral red flags — skip AI
                return None
            # If behaviorally suspicious, fall through to AI analysis

        # ---- Step 3: Minimum Flow Size Filter ----
        if pkts < NORMAL_FLOW_THRESHOLDS['min_packets_for_analysis']:
            return None

        # ---- Step 4: SOC Whitelist Check ----
        whitelisted_types = self.ai_whitelist.get(src_ip, set())

        # ---- Step 5: Pre-flagged flows (from simulation / manual injection) ----
        if flow_data.get('is_suspicious') and flow_data.get('threat_type'):
            threat_type = flow_data['threat_type']
            if threat_type in whitelisted_types:
                return None
            # FIX Phase-1: Replace random.uniform with deterministic confidence.
            # Values are calibrated per threat type to match auto-block requirements.
            _SIMULATION_CONFIDENCE = {
                'DoS/DDoS':    94.0,
                'Port Scan':   91.0,
                'Brute Force': 92.0,
                'Malware':     93.0,
            }
            confidence = _SIMULATION_CONFIDENCE.get(threat_type, 91.0)
            severity = self._determine_severity(threat_type, confidence)
            result = {
                'timestamp': datetime.now().isoformat(),
                'src_ip': src_ip,
                'dst_ip': flow_data.get('dst_ip', 'N/A'),
                'protocol': self._proto_name(flow_data.get('protocol', 6)),
                'dst_port': flow_data.get('dst_port', 0),
                'packet_size': flow_data.get('bidirectional_bytes', 0),
                'threat_type': threat_type,
                'confidence': round(confidence, 2),
                'severity': severity,
                'detected_by': 'rule_based',
                'description': self._get_threat_description(threat_type, src_ip),
                'flow_info': self._flow_summary(flow_data),
            }

        # ---- Step 6: FIX #1 — AI-Based Flow Detection with per-threat thresholds ----
        if result is None and self.iso_model and self.scaler:
            try:
                import numpy as np
                features = self._extract_flow_features(flow_data)
                feature_array = np.array([features])
                scaled = self.scaler.transform(feature_array)
                anomaly = self.iso_model.predict(scaled)[0]

                if int(anomaly) == -1:  # Anomaly detected by Isolation Forest
                    threat_type = 'Unknown'
                    confidence = 70.0

                    if self.xgb_model:
                        pred = self.xgb_model.predict(feature_array)[0]
                        proba = self.xgb_model.predict_proba(feature_array)[0]

                        if int(pred) < len(FLOW_ATTACK_NAMES) - 1:  # Not "Normal"
                            threat_type = FLOW_ATTACK_NAMES[int(pred)]
                            confidence = float(max(proba)) * 100

                            # FIX: Guard against DoS false positives on small flows.
                            # New TCP connections start with a SYN packet and can
                            # briefly resemble a SYN-flood before more data arrives.
                            if threat_type == 'DoS/DDoS' and pkts < DOS_MIN_PACKETS:
                                return None  # Not enough packets to confirm DoS

                            # FIX: Suppress DoS for IPs already flagged by WAF
                            # sqlmap/Hydra rapid HTTP requests look like DoS at the network layer
                            if threat_type == 'DoS/DDoS':
                                try:
                                    from app import BRUTE_FORCE_BLOCKED_IPS
                                    if src_ip in BRUTE_FORCE_BLOCKED_IPS:
                                        return None
                                except ImportError:
                                    pass
                        else:
                            return None  # XGBoost classified as Normal — trust it

                    # ---- FIX #1: OSINT Boost applied BEFORE threshold check ----
                    if src_ip in self.osint_blacklist:
                        confidence = min(99.0, confidence + OSINT_CONFIDENCE_BOOST)
                        threat_type = f"{threat_type} (OSINT Match)"

                    # ---- FIX #1: Per-threat confidence threshold (was fixed 97%) ----
                    # Trusted apps require a higher bar to avoid false positives
                    if is_trusted_app:
                        required_confidence = TRUSTED_APP_CONFIDENCE_THRESHOLD
                    else:
                        required_confidence = THREAT_CONFIDENCE_THRESHOLDS.get(
                            threat_type.replace(' (OSINT Match)', ''), 82.0
                        )

                    if confidence < required_confidence:
                        return None

                    # ---- SOC Whitelist ----
                    if threat_type.replace(' (OSINT Match)', '') in whitelisted_types:
                        return None

                    severity = self._determine_severity(threat_type, confidence)
                    result = {
                        'timestamp': datetime.now().isoformat(),
                        'src_ip': src_ip,
                        'dst_ip': flow_data.get('dst_ip', 'N/A'),
                        'protocol': self._proto_name(flow_data.get('protocol', 6)),
                        'dst_port': flow_data.get('dst_port', 0),
                        'packet_size': flow_data.get('bidirectional_bytes', 0),
                        'threat_type': threat_type,
                        'confidence': round(confidence, 2),
                        'severity': severity,
                        'detected_by': 'isolation_forest',
                        'description': self._get_threat_description(threat_type, src_ip),
                        'flow_info': self._flow_summary(flow_data),
                    }
            except Exception as e:
                print(f"[ThreatEngine] AI analysis error: {e}")

        if result:
            self._process_detection(result)

        return result

    def _extract_flow_features(self, flow_data):
        """
        Extract 20 flow features for AI model input.
        Phase-2 Fix: Full clamping to match CICIDS2017/2018 training ranges.
        Fixes:
          - bytes_ratio: was inf/nan when dst2src=0. Now capped at 9999.
          - stddev_ps: was 0 for single-packet flows. Uses 10% of mean as proxy.
          - All values clamped to training-observed max to prevent outlier drift.
        """
        s2d      = max(float(flow_data.get('src2dst_bytes', 0)), 0.0)
        d2s      = max(float(flow_data.get('dst2src_bytes', 0)), 0.0)
        pkts     = max(int(flow_data.get('bidirectional_packets', 1)), 1)
        syn      = max(int(flow_data.get('bidirectional_syn_packets', 0)), 0)
        dur      = max(float(flow_data.get('bidirectional_duration_ms', 0)), 0.0)
        byt      = max(float(flow_data.get('bidirectional_bytes', 0)), 0.0)
        mean_ps  = max(float(flow_data.get('bidirectional_mean_ps', 0)), 0.0)
        std_ps   = max(float(flow_data.get('bidirectional_stddev_ps', 0)), 0.0)
        max_ps   = max(float(flow_data.get('bidirectional_max_ps', 0)), 0.0)
        min_ps   = max(float(flow_data.get('bidirectional_min_ps', 0)), 0.0)
        mean_iat = max(float(flow_data.get('bidirectional_mean_piat_ms', 0)), 0.0)
        std_iat  = max(float(flow_data.get('bidirectional_stddev_piat_ms', 0)), 0.0)

        # Fix: stddev=0 for single-packet flows misleads the model → use 10% of mean
        if std_ps == 0.0 and mean_ps > 0:
            std_ps = mean_ps * 0.1

        # Fix: bytes_ratio → inf when dst_bytes=0 (SYN-only flows). Cap at 9999.
        bytes_ratio = min(s2d / max(d2s, 1.0), 9999.0)

        return [
            min(dur,    600000.0),   # bidirectional_duration_ms  (max: 10 min)
            min(pkts,   100000),     # bidirectional_packets
            min(byt,    50_000_000), # bidirectional_bytes         (max: 50 MB)
            min(s2d,    50_000_000), # src2dst_bytes
            min(d2s,    50_000_000), # dst2src_bytes
            min(mean_ps,  65535.0),  # bidirectional_mean_ps
            min(std_ps,   65535.0),  # bidirectional_stddev_ps
            min(max_ps,   65535.0),  # bidirectional_max_ps
            min(min_ps,   65535.0),  # bidirectional_min_ps
            min(mean_iat, 600000.0), # bidirectional_mean_piat_ms
            min(std_iat,  600000.0), # bidirectional_stddev_piat_ms
            min(syn,      10000),    # bidirectional_syn_packets
            min(int(flow_data.get('bidirectional_rst_packets', 0)), 10000),
            min(int(flow_data.get('bidirectional_fin_packets', 0)), 10000),
            min(int(flow_data.get('bidirectional_psh_packets', 0)), 10000),
            min(int(flow_data.get('bidirectional_ack_packets', 0)), 10000),
            min(syn / pkts, 1.0),    # syn_ratio   (FIX #5 — replaces src_port)
            min(int(flow_data.get('dst_port', 0)), 65535),
            int(flow_data.get('protocol', 6)),
            bytes_ratio,             # src/dst bytes ratio (capped at 9999)
        ]

    def _flow_summary(self, flow_data):
        """Generate a human-readable flow summary."""
        dur = flow_data.get('bidirectional_duration_ms', 0)
        pkts = flow_data.get('bidirectional_packets', 0)
        byt = flow_data.get('bidirectional_bytes', 0)
        app = flow_data.get('application_name', 'Unknown')
        return f"App: {app} | Duration: {dur:.0f}ms | Packets: {pkts} | Bytes: {byt}"

    def _proto_name(self, proto_num):
        """Convert protocol number to name."""
        return {6: 'TCP', 17: 'UDP', 1: 'ICMP'}.get(proto_num, f'Proto-{proto_num}')

    # ================================================================
    # Detection Processing (same as before — save to DB, auto-block)
    # ================================================================
    def _process_detection(self, detection):
        """Process detection: save to DB, auto-block, etc."""
        self.detection_events.append(detection)
        src_ip = detection['src_ip']

        with self._lock:
            self.connection_tracker[src_ip]['threats'] += 1

        threat_id = None
        if self.db_callback:
            try:
                attack_type_id = self.ATTACK_TYPE_MAP.get(detection['threat_type'], 1)
                threat_id = self.db_callback(
                    '''INSERT INTO threats (source_ip, destination_ip, source_port, destination_port,
                       protocol, attack_type_id, severity, confidence, description, status, detected_by)
                       VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)''',
                    (detection['src_ip'], detection['dst_ip'], 0, detection['dst_port'],
                     detection['protocol'], attack_type_id, detection['severity'],
                     detection['confidence'], detection['description'], 'active',
                     detection['detected_by']),
                    commit=True
                )

                self.db_callback(
                    '''INSERT INTO network_monitor_logs (source_ip, destination_ip, protocol,
                       packet_size, threat_type, action_taken, confidence)
                       VALUES (%s, %s, %s, %s, %s, %s, %s)''',
                    (detection['src_ip'], detection['dst_ip'], detection['protocol'],
                     detection['packet_size'], detection['threat_type'], 'detected',
                     detection['confidence']),
                    commit=True
                )

                priority = 'P1' if detection['severity'] == 'critical' else 'P2' if detection['severity'] == 'high' else 'P3'
                self.db_callback(
                    '''INSERT INTO soc_incidents (incident_title, incident_description, severity, status,
                       assigned_to, assigned_role, threat_id, response_actions)
                       VALUES (%s, %s, %s, %s, %s, %s, %s, %s)''',
                    (f"Flow Monitor: {detection['threat_type']} from {detection['src_ip']}",
                     detection['description'], detection['severity'], 'open',
                     'System Monitor', 'operations_monitor', threat_id,
                     'Auto-detected by Flow-Based Network Monitor'),
                    commit=True
                )
            except Exception as e:
                print(f"[ThreatEngine] DB error: {e}")

        # Auto-block
        if detection['severity'] in ('critical', 'high') and detection['confidence'] >= 90:
            block_event = {
                'timestamp': detection['timestamp'],
                'ip': detection['src_ip'],
                'threat_type': detection['threat_type'],
                'severity': detection['severity'],
                'confidence': detection['confidence'],
                'threat_id': threat_id,
                'action': 'auto_blocked',
            }
            self.auto_block_log.append(block_event)

            if self.auto_block_callback and threat_id:
                try:
                    self.auto_block_callback(
                        detection['src_ip'], detection['severity'],
                        detection['confidence'], threat_id
                    )
                    self._block_ip_os(detection['src_ip'])
                except Exception as e:
                    print(f"[ThreatEngine] Auto-block error: {e}")

    @staticmethod
    def _validate_ip(ip_address):
        """Validate IP address format to prevent command injection."""
        if not ip_address or not isinstance(ip_address, str):
            return False
        # IPv4 validation
        ipv4_pattern = r'^(\d{1,3}\.){3}\d{1,3}$'
        # IPv6 validation (simplified)
        ipv6_pattern = r'^[0-9a-fA-F:]+$'
        if re.match(ipv4_pattern, ip_address):
            parts = ip_address.split('.')
            return all(0 <= int(p) <= 255 for p in parts)
        if re.match(ipv6_pattern, ip_address) and len(ip_address) <= 45:
            return True
        return False

    def _block_ip_os(self, ip_address):
        """Block IP at OS Firewall level (with input validation)."""
        # SECURITY: Validate IP to prevent command injection
        if not self._validate_ip(ip_address):
            logger.warning(f"[ThreatEngine] Invalid IP address rejected: {ip_address!r}")
            return

        system = platform.system().lower()
        logger.info(f"[ThreatEngine] Attempting OS-level block for {ip_address} on {system}")
        try:
            if system == 'windows':
                # SECURITY: Using list args instead of shell=True to prevent injection
                result = subprocess.run(
                    ['netsh', 'advfirewall', 'firewall', 'add', 'rule',
                     f'name=CyberIDS_Block_{ip_address}', 'dir=in', 'action=block',
                     f'remoteip={ip_address}'],
                    capture_output=True, text=True
                )
                if result.returncode != 0:
                    logger.warning(f"[ThreatEngine] Windows Firewall Warning: {result.stderr.strip()}")
                else:
                    logger.info(f"[ThreatEngine] Blocked {ip_address} in Windows Firewall.")
            elif system == 'linux':
                result = subprocess.run(
                    ['iptables', '-A', 'INPUT', '-s', ip_address, '-j', 'DROP'],
                    capture_output=True, text=True
                )
                if result.returncode != 0:
                    logger.warning(f"[ThreatEngine] iptables Warning: {result.stderr.strip()}")
                else:
                    logger.info(f"[ThreatEngine] Blocked {ip_address} in iptables.")
        except Exception as e:
            logger.error(f"[ThreatEngine] Firewall command failed: {e}")

    # ================================================================
    # Statistics & Reporting
    # ================================================================
    def record_bandwidth(self):
        """Record bandwidth snapshot for charting."""
        with self._lock:
            self.bandwidth_history.append({
                'timestamp': datetime.now().strftime('%H:%M:%S'),
                'bytes_per_sec': self._bytes_window,
                'packets_per_sec': self._packets_window,
                'flows_per_sec': self._flows_window,
            })
            self._bytes_window = 0
            self._packets_window = 0
            self._flows_window = 0

            # Cleanup old connection tracker entries to prevent memory leak
            if len(self.connection_tracker) > 5000:
                sorted_ips = sorted(
                    self.connection_tracker.items(),
                    key=lambda x: x[1].get('last_seen', ''),
                    reverse=True
                )
                self.connection_tracker = defaultdict(
                    lambda: {'count': 0, 'bytes': 0, 'last_seen': None, 'threats': 0},
                    dict(sorted_ips[:2000])
                )

    def get_detection_events(self, count=50):
        return list(self.detection_events)[-count:]

    def get_auto_block_log(self, count=30):
        return list(self.auto_block_log)[-count:]

    def get_bandwidth_history(self):
        return list(self.bandwidth_history)

    def get_top_talkers(self, count=10):
        with self._lock:
            sorted_ips = sorted(
                self.connection_tracker.items(),
                key=lambda x: x[1]['count'],
                reverse=True
            )[:count]

        result = []
        for ip, data in sorted_ips:
            safe_data = {k: (list(v) if isinstance(v, set) else dict(v) if isinstance(v, defaultdict) else v)
                         for k, v in data.items()}
            result.append({'ip': ip, **safe_data})
        return result

    def get_summary(self):
        events = list(self.detection_events)
        blocks = list(self.auto_block_log)
        bw = list(self.bandwidth_history)
        return {
            'total_detections': len(events),
            'total_auto_blocks': len(blocks),
            'avg_bandwidth': sum(b['bytes_per_sec'] for b in bw) / max(len(bw), 1),
            'current_bandwidth': bw[-1]['bytes_per_sec'] if bw else 0,
            'current_pps': bw[-1]['packets_per_sec'] if bw else 0,
            'unique_threat_ips': len(set(e['src_ip'] for e in events)),
            'severity_breakdown': {
                'critical': sum(1 for e in events if e['severity'] == 'critical'),
                'high': sum(1 for e in events if e['severity'] == 'high'),
                'medium': sum(1 for e in events if e['severity'] == 'medium'),
                'low': sum(1 for e in events if e['severity'] == 'low'),
            }
        }

    def _determine_severity(self, threat_type, confidence):
        high_severity_types = {'DoS/DDoS', 'Malware', 'Command Injection'}
        if threat_type in high_severity_types and confidence >= 95:
            return 'critical'
        elif threat_type in high_severity_types or confidence >= 93:
            return 'high'
        elif confidence >= 80:
            return 'medium'
        return 'low'

    def _get_threat_description(self, threat_type, src_ip):
        descriptions = {
            'DoS/DDoS': f'DDoS attack detected — abnormal flow pattern from {src_ip}',
            'Port Scan': f'Port scanning detected — probe flows from {src_ip}',
            'Brute Force': f'Brute force auth attack — repeated short flows from {src_ip}',
            'Malware': f'Malware C2/exfiltration pattern detected from {src_ip}',
            'SQL Injection': f'SQL Injection attempt from {src_ip}',
            'XSS': f'Cross-Site Scripting payload from {src_ip}',
            'Phishing': f'Phishing-related activity from {src_ip}',
            'Command Injection': f'OS command injection from {src_ip}',
        }
        return descriptions.get(threat_type, f'Suspicious flow from {src_ip}')


class NetworkAnalyzer:
    """Enterprise Network traffic capture, analysis, and threat detection."""

    def __init__(self):
        self.is_monitoring = False
        self.captured_packets = []  # Recent flow summaries for the dashboard
        self.monitor_thread = None
        self.bandwidth_thread = None
        self.stats = {
            'total_packets': 0,
            'total_flows': 0,
            'tcp_count': 0,
            'udp_count': 0,
            'icmp_count': 0,
            'other_count': 0,
            'start_time': None,
            'suspicious_count': 0,
            'dpi_safe_count': 0,
        }
        self.threat_engine = ThreatDetectionEngine()

    def _detect_active_interface(self):
        """Auto-detect active network interface on Windows.
        Returns the full NPF device path (e.g. \\Device\\NPF_{GUID}) on Windows.
        """
        try:
            import os

            tshark_cmd = "tshark"
            if platform.system() == "Windows":
                tshark_cmd = r"C:\Program Files\Wireshark\tshark.exe"
                if not os.path.exists(tshark_cmd):
                    tshark_cmd = "tshark"

            result = subprocess.run([tshark_cmd, "-D"], capture_output=True, text=True, check=True)
            interfaces = result.stdout.splitlines()

            best_iface = None
            for line in interfaces:
                stripped = line.strip()
                if not stripped:
                    continue

                # Format: "5. \Device\NPF_{GUID} (Description)"
                dot_pos = stripped.find('. ')
                if dot_pos < 0:
                    continue

                rest = stripped[dot_pos + 2:]  # Everything after "N. "

                # Extract device path (before the description in parentheses)
                paren_pos = rest.find(' (')
                if paren_pos > 0:
                    device_path = rest[:paren_pos].strip()
                    desc = rest[paren_pos:].strip().lower()
                else:
                    device_path = rest.strip()
                    desc = ""

                # Skip virtual/loopback/bluetooth/usb/etw interfaces
                if any(skip in desc for skip in ['loopback', 'vmware', 'virtualbox', 'bluetooth', 'usbpcap', 'etw']):
                    continue

                if best_iface is None:
                    best_iface = device_path

                if 'wi-fi' in desc or 'wifi' in desc or 'wireless' in desc:
                    print(f"[NetworkAnalyzer] Selected Wi-Fi interface: {device_path}")
                    return device_path

            if best_iface:
                print(f"[NetworkAnalyzer] Selected interface: {best_iface}")
                return best_iface

            print("[NetworkAnalyzer] No suitable interface found, falling back to 'Wi-Fi'")
            return "Wi-Fi"
        except Exception as e:
            print(f"[NetworkAnalyzer] Interface detection failed: {e}")
            return "Wi-Fi"

    def set_db_callback(self, db_callback):
        self.threat_engine.db_callback = db_callback

    def set_auto_block_callback(self, callback):
        self.threat_engine.auto_block_callback = callback

    def set_models(self, iso_model, xgb_model, scaler):
        self.threat_engine.set_models(iso_model, xgb_model, scaler)

    def add_false_positive(self, ip, threat_type):
        self.threat_engine.add_false_positive(ip, threat_type)

    def start_monitoring(self, interface=None, use_simulation=False):
        """Start network monitoring with flow-based threat detection."""
        if self.is_monitoring:
            return {'status': 'already_running', 'message': 'Monitoring is already active'}

        if use_simulation:
            self.is_monitoring = True
            self.threat_engine.is_active = True
            self.stats['start_time'] = datetime.now().isoformat()
            self.monitor_thread = threading.Thread(target=self._simulate_traffic, daemon=True)
            self.monitor_thread.start()
            self.bandwidth_thread = threading.Thread(target=self._bandwidth_recorder, daemon=True)
            self.bandwidth_thread.start()
            return {'status': 'started', 'message': 'Monitoring started (Simulation Mode)', 'mode': 'simulation'}

        # Detect the correct network interface
        detected_iface = self._detect_active_interface()
        if detected_iface:
            interface = detected_iface

        print(f"[NetworkAnalyzer] Will use interface: {interface}")

        # Real mode priority: Scapy (< 10ms latency) > PyShark (200-2000ms) > NFStream
        # Phase-3: Scapy bypasses tshark subprocess entirely (direct raw socket).
        if SCAPY_AVAILABLE:
            self.is_monitoring = True
            self.threat_engine.is_active = True
            self.stats['start_time'] = datetime.now().isoformat()

            self.monitor_thread = threading.Thread(
                target=self._capture_live_scapy, args=(interface,), daemon=True
            )
            self.monitor_thread.start()

            self.bandwidth_thread = threading.Thread(target=self._bandwidth_recorder, daemon=True)
            self.bandwidth_thread.start()

            return {'status': 'started', 'message': f'Enterprise Network Monitor started — Scapy Engine (< 10ms) on {interface}', 'mode': 'scapy'}

        elif PYSHARK_AVAILABLE:
            self.is_monitoring = True
            self.threat_engine.is_active = True
            self.stats['start_time'] = datetime.now().isoformat()

            self.monitor_thread = threading.Thread(
                target=self._capture_live_pyshark, args=(interface,), daemon=True
            )
            self.monitor_thread.start()

            self.bandwidth_thread = threading.Thread(target=self._bandwidth_recorder, daemon=True)
            self.bandwidth_thread.start()

            return {'status': 'started', 'message': f'Enterprise Network Monitor started — PyShark Engine on {interface}', 'mode': 'pyshark'}

        elif NFSTREAM_AVAILABLE:
            self.is_monitoring = True
            self.threat_engine.is_active = True
            self.stats['start_time'] = datetime.now().isoformat()

            self.monitor_thread = threading.Thread(
                target=self._capture_live_nfstream, args=(interface,), daemon=True
            )
            self.monitor_thread.start()

            self.bandwidth_thread = threading.Thread(target=self._bandwidth_recorder, daemon=True)
            self.bandwidth_thread.start()

            return {'status': 'started', 'message': 'Enterprise Flow Monitor started — NFStream DPI Engine', 'mode': 'nfstream'}

        return {'status': 'error', 'message': 'Neither PyShark nor NFStream is available. Install with: pip install pyshark'}

    def stop_monitoring(self):
        self.is_monitoring = False
        self.threat_engine.is_active = False

        # FIX Phase-1: Reset all rate-based trackers when monitoring stops.
        # This prevents state contamination between attack sessions.
        # Without this, running hping3 then nmap causes cross-session false positives.
        engine = self.threat_engine
        with engine._lock:
            engine._scan_tracker.clear()
            engine._reported_scan_ips.clear()
            engine._syn_tracker.clear()
            engine._reported_syn_pairs.clear()
            # Reset reported sets (Port Scan uses set; SYN Flood uses dict — handle both)
            if not isinstance(engine._reported_scan_ips, set):
                engine._reported_scan_ips = set()

        return {
            'status': 'stopped',
            'message': 'Network monitoring stopped (trackers reset)',
            'stats': self.get_stats()
        }

    def get_stats(self):
        return dict(self.stats)

    def get_recent_packets(self, count=50):
        return self.captured_packets[-count:] if self.captured_packets else []

    def extract_features(self, flow_data):
        """Extract ML features from flow data (for API compatibility)."""
        return {f: flow_data.get(f, 0) for f in FLOW_FEATURES}

    def _bandwidth_recorder(self):
        while self.is_monitoring:
            time.sleep(2)
            self.threat_engine.record_bandwidth()

    # ================================================================
    # NFStream Live Capture — Primary Engine
    # ================================================================
    def _capture_live_nfstream(self, interface):
        """Capture live flows using NFStream with DPI."""
        try:
            print(f"[NetworkAnalyzer] Starting NFStream capture on: {interface}")

            streamer = NFStreamer(
                source=interface,
                idle_timeout=15,      # Flow expires after 15s of inactivity
                active_timeout=120,   # Long flows reported every 120s
                accounting_mode=3,    # Full accounting
                n_dissections=20,     # DPI depth
                statistical_analysis=True,  # Enable flow statistics
            )

            for flow in streamer:
                if not self.is_monitoring:
                    break

                flow_data = {
                    'timestamp': datetime.now().isoformat(),
                    'src_ip': flow.src_ip,
                    'dst_ip': flow.dst_ip,
                    'src_port': flow.src_port,
                    'dst_port': flow.dst_port,
                    'protocol': flow.protocol,
                    'application_name': flow.application_name,
                    'application_category_name': flow.application_category_name,
                    # Flow statistics
                    'bidirectional_duration_ms': flow.bidirectional_duration_ms,
                    'bidirectional_packets': flow.bidirectional_packets,
                    'bidirectional_bytes': flow.bidirectional_bytes,
                    'src2dst_bytes': flow.src2dst_bytes,
                    'dst2src_bytes': flow.dst2src_bytes,
                    'bidirectional_mean_ps': flow.bidirectional_mean_ps,
                    'bidirectional_stddev_ps': flow.bidirectional_stddev_ps,
                    'bidirectional_max_ps': flow.bidirectional_max_ps,
                    'bidirectional_min_ps': flow.bidirectional_min_ps,
                    'bidirectional_mean_piat_ms': flow.bidirectional_mean_piat_ms,
                    'bidirectional_stddev_piat_ms': flow.bidirectional_stddev_piat_ms,
                    'bidirectional_syn_packets': flow.bidirectional_syn_packets,
                    'bidirectional_rst_packets': flow.bidirectional_rst_packets,
                    'bidirectional_fin_packets': flow.bidirectional_fin_packets,
                    'bidirectional_psh_packets': flow.bidirectional_psh_packets,
                    'bidirectional_ack_packets': flow.bidirectional_ack_packets,
                    'is_suspicious': False,
                    'threat_type': None,
                    # UI fields
                    'size': flow.bidirectional_bytes,
                }

                # Store for dashboard
                self.captured_packets.append(flow_data)
                self.stats['total_packets'] += flow.bidirectional_packets
                self.stats['total_flows'] += 1

                if flow.protocol == 6:
                    self.stats['tcp_count'] += 1
                elif flow.protocol == 17:
                    self.stats['udp_count'] += 1
                elif flow.protocol == 1:
                    self.stats['icmp_count'] += 1
                else:
                    self.stats['other_count'] += 1

                # Run flow analysis
                result = self.threat_engine.analyze_flow(flow_data)
                if result:
                    self.stats['suspicious_count'] += 1
                elif flow.application_name in SAFE_APPLICATIONS:
                    self.stats['dpi_safe_count'] += 1

                # Limit buffer
                if len(self.captured_packets) > 1000:
                    self.captured_packets = self.captured_packets[-500:]

        except Exception as e:
            print(f"[NetworkAnalyzer] NFStream capture error: {e}")
            self.is_monitoring = False
            self.threat_engine.is_active = False


    # ================================================================
    # Scapy Live Capture — Phase-3 Primary Engine (< 10ms latency)
    # Replaces PyShark tshark subprocess with direct raw socket capture
    # ================================================================
    def _resolve_scapy_interface(self, npf_interface):
        """
        Convert NPF device path (used by PyShark/Wireshark) to Scapy interface name.
        Example: \\Device\\NPF_{GUID} -> 'Wi-Fi' or 'Ethernet'
        Returns None to use the default interface if conversion fails.
        """
        try:
            from scapy.arch.windows import get_windows_if_list
            ifaces = get_windows_if_list()
            # Extract GUID from NPF path
            guid_match = None
            if npf_interface and '{' in npf_interface:
                import re as _re
                m = _re.search(r'\{([0-9A-Fa-f-]+)\}', npf_interface)
                if m:
                    guid_match = ('{' + m.group(1) + '}').upper()

            if guid_match:
                for iface in ifaces:
                    if iface.get('guid', '').upper() == guid_match:
                        name = iface.get('name', '')
                        print(f"[NetworkAnalyzer] Scapy interface resolved: {npf_interface} -> {name}")
                        return name or None

            # Fallback: return the interface name if it looks like a plain name
            if npf_interface and not npf_interface.startswith('\\'):
                return npf_interface

        except Exception as e:
            print(f"[NetworkAnalyzer] Interface resolution warning: {e}")

        print("[NetworkAnalyzer] Using default interface for Scapy")
        return None   # None = Scapy uses default (usually works on Windows)

    def _capture_live_scapy(self, interface):
        """
        Phase-3: High-performance packet capture using Scapy AsyncSniffer.
        Architecture: Direct BPF socket -> Python callback (no tshark subprocess).
        Latency: < 10ms vs 200-2000ms for PyShark.
        """
        if not SCAPY_AVAILABLE:
            print("[NetworkAnalyzer] Scapy not available, falling back to PyShark")
            self._capture_live_pyshark(interface)
            return

        # Flow tracking (identical structure to PyShark version)
        ip_flows = defaultdict(lambda: {
            'packets': 0, 'bytes': 0, 'start': time.time(),
            'src_port': 0, 'dst_port': 0, 'protocol': 6,
            'syn': 0, 'rst': 0, 'fin': 0, 'psh': 0, 'ack': 0,
            'sizes': [], 'iats': [], 'last_pkt_time': time.time(),
            'src_bytes': 0, 'dst_bytes': 0,
        })

        def flush_flow(key, flow_info, src_ip, dst_ip):
            """Convert accumulated packets into a flow dict and run AI analysis."""
            import numpy as np
            sizes = flow_info['sizes'] if flow_info['sizes'] else [0]
            iats_ms = [x * 1000 for x in flow_info['iats']] if flow_info['iats'] else [0]
            flow_data = {
                'timestamp': datetime.now().isoformat(),
                'src_ip': src_ip,
                'dst_ip': dst_ip,
                'src_port': flow_info['src_port'],
                'dst_port': flow_info['dst_port'],
                'protocol': flow_info['protocol'],
                'application_name': '',
                'application_category_name': '',
                'bidirectional_duration_ms': (time.time() - flow_info['start']) * 1000,
                'bidirectional_packets': flow_info['packets'],
                'bidirectional_bytes': flow_info['bytes'],
                'src2dst_bytes': flow_info['src_bytes'],
                'dst2src_bytes': flow_info['dst_bytes'],
                'bidirectional_mean_ps': float(np.mean(sizes)),
                'bidirectional_stddev_ps': float(np.std(sizes)) if len(sizes) > 1 else float(np.mean(sizes)) * 0.1,
                'bidirectional_max_ps': float(np.max(sizes)),
                'bidirectional_min_ps': float(np.min(sizes)),
                'bidirectional_mean_piat_ms': float(np.mean(iats_ms)),
                'bidirectional_stddev_piat_ms': float(np.std(iats_ms)) if len(iats_ms) > 1 else 0,
                'bidirectional_syn_packets': flow_info['syn'],
                'bidirectional_rst_packets': flow_info['rst'],
                'bidirectional_fin_packets': flow_info['fin'],
                'bidirectional_psh_packets': flow_info['psh'],
                'bidirectional_ack_packets': flow_info['ack'],
                'is_suspicious': False,
                'threat_type': None,
                'size': flow_info['bytes'],
            }
            self.captured_packets.append(flow_data)
            self.stats['total_flows'] += 1
            self.threat_engine.analyze_flow(flow_data)
            if len(self.captured_packets) > 1000:
                self.captured_packets = self.captured_packets[-500:]

        def process_packet_scapy(pkt):
            """Process a single Scapy packet — same logic as PyShark version."""
            if not self.is_monitoring:
                return
            if IP not in pkt:
                return
            try:
                ip = pkt[IP]
                src_ip  = ip.src
                dst_ip  = ip.dst
                pkt_size = len(pkt)
                now = time.time()

                if TCP in pkt:
                    tcp = pkt[TCP]
                    proto = 6
                    src_port = tcp.sport
                    dst_port = tcp.dport
                    try:
                        flags = int(tcp.flags)
                    except Exception:
                        flags = 0
                elif UDP in pkt:
                    udp = pkt[UDP]
                    proto    = 17
                    src_port = udp.sport
                    dst_port = udp.dport
                    flags    = 0
                elif ICMP in pkt:
                    proto    = 1
                    src_port = 0
                    dst_port = 0
                    flags    = 0
                else:
                    proto    = ip.proto
                    src_port = 0
                    dst_port = 0
                    flags    = 0

                key  = (src_ip, dst_ip, src_port, dst_port, proto)
                flow = ip_flows[key]
                flow['packets']  += 1
                flow['bytes']    += pkt_size
                flow['src_port']  = src_port
                flow['dst_port']  = dst_port
                flow['protocol']  = proto
                flow['sizes'].append(pkt_size)
                flow['src_bytes'] += pkt_size

                iat = now - flow['last_pkt_time']
                if flow['packets'] > 1:
                    flow['iats'].append(iat)
                flow['last_pkt_time'] = now

                # TCP flag counters
                is_pure_syn = False
                if proto == 6:
                    f = flags
                    if f & 0x02: flow['syn'] += 1
                    if f & 0x04: flow['rst'] += 1
                    if f & 0x01: flow['fin'] += 1
                    if f & 0x08: flow['psh'] += 1
                    if f & 0x10: flow['ack'] += 1
                    is_pure_syn = bool(f & 0x02) and not bool(f & 0x10)

                self.stats['total_packets'] += 1
                if proto == 6:   self.stats['tcp_count']   += 1
                elif proto == 17: self.stats['udp_count']   += 1
                elif proto == 1:  self.stats['icmp_count']  += 1

                # ---- Real-time Rate-Based Detection (per-packet) ----
                if is_pure_syn and dst_port > 0:
                    scan_result = self.threat_engine.check_port_scan(src_ip, dst_ip, dst_port)
                    if scan_result:
                        self.stats['suspicious_count'] += 1
                    flood_result = self.threat_engine.check_syn_flood(src_ip, dst_ip, dst_port)
                    if flood_result:
                        self.stats['suspicious_count'] += 1

                # Live dashboard pkt_entry (real stddev/mean from sizes list)
                proto_name = {6: 'TCP', 17: 'UDP', 1: 'ICMP'}.get(proto, f'Proto-{proto}')
                mean_ps = flow['bytes'] / max(flow['packets'], 1)
                pkt_entry = {
                    'timestamp': datetime.now().isoformat(),
                    'src_ip': src_ip, 'dst_ip': dst_ip,
                    'src_port': src_port, 'dst_port': dst_port,
                    'protocol': proto, 'protocol_name': proto_name,
                    'application_name': '', 'application_category_name': '',
                    'bidirectional_duration_ms': (now - flow['start']) * 1000,
                    'bidirectional_packets': flow['packets'],
                    'bidirectional_bytes': flow['bytes'],
                    'src2dst_bytes': flow['src_bytes'],
                    'dst2src_bytes': flow['dst_bytes'],
                    'bidirectional_mean_ps': mean_ps,
                    'bidirectional_stddev_ps': (
                        (sum((s - mean_ps)**2 for s in flow['sizes'])
                         / max(len(flow['sizes']) - 1, 1)) ** 0.5
                        if len(flow['sizes']) > 1 else mean_ps * 0.1
                    ),
                    'bidirectional_max_ps': max(flow['sizes']) if flow['sizes'] else pkt_size,
                    'bidirectional_min_ps': min(flow['sizes']) if flow['sizes'] else pkt_size,
                    'bidirectional_mean_piat_ms': (
                        (sum(flow['iats']) / len(flow['iats'])) * 1000 if flow['iats'] else 0
                    ),
                    'bidirectional_stddev_piat_ms': (
                        (sum((x - sum(flow['iats'])/len(flow['iats']))**2 for x in flow['iats'])
                         / max(len(flow['iats']) - 1, 1)) ** 0.5 * 1000
                        if len(flow['iats']) > 1 else 0
                    ),
                    'bidirectional_syn_packets': flow['syn'],
                    'bidirectional_rst_packets': flow['rst'],
                    'bidirectional_fin_packets': flow['fin'],
                    'bidirectional_psh_packets': flow['psh'],
                    'bidirectional_ack_packets': flow['ack'],
                    'is_suspicious': False,
                    'threat_type': None,
                    'size': pkt_size,
                }
                self.captured_packets.append(pkt_entry)
                if len(self.captured_packets) > 1000:
                    self.captured_packets = self.captured_packets[-500:]

                # ---- Flush completed flows to AI ----
                elapsed = now - flow['start']
                if (elapsed > 3 or flow['packets'] >= 10) and flow['packets'] >= 3:
                    flush_flow(key, flow, src_ip, dst_ip)
                    del ip_flows[key]
                elif elapsed > 20:
                    if flow['packets'] >= 2:
                        flush_flow(key, flow, src_ip, dst_ip)
                    if key in ip_flows:
                        del ip_flows[key]

            except Exception as e:
                pass   # Silently skip malformed packets

        # Resolve interface name for Scapy
        scapy_iface = self._resolve_scapy_interface(interface)
        print(f"[NetworkAnalyzer] Starting Scapy capture — latency < 10ms — interface: {scapy_iface or 'default'}")

        try:
            sniffer = AsyncSniffer(
                iface=scapy_iface,
                prn=process_packet_scapy,
                store=False,           # Do NOT store packets in memory
                filter="ip",           # BPF filter: IPv4 only (skip ARP, etc.)
            )
            sniffer.start()
            print("[NetworkAnalyzer] Scapy AsyncSniffer started successfully")
            while self.is_monitoring:
                time.sleep(0.5)
            sniffer.stop()
            print("[NetworkAnalyzer] Scapy AsyncSniffer stopped")
        except Exception as e:
            print(f"[NetworkAnalyzer] Scapy capture error: {e}")
            print("[NetworkAnalyzer] Falling back to PyShark...")
            if self.is_monitoring and PYSHARK_AVAILABLE:
                self._capture_live_pyshark(interface)
        finally:
            self.is_monitoring = False
            self.threat_engine.is_active = False

    # ================================================================
    # PyShark Fallback (for systems without NFStream)
    # ================================================================
    def _capture_live_pyshark(self, interface):
        """Capture live packets using PyShark as fallback."""
        if not PYSHARK_AVAILABLE:
            print("[NetworkAnalyzer] PyShark not available")
            self.is_monitoring = False
            return

        # Track per-IP flows for aggregation
        ip_flows = defaultdict(lambda: {
            'packets': 0, 'bytes': 0, 'start': time.time(),
            'src_port': 0, 'dst_port': 0, 'protocol': 6,
            'syn': 0, 'rst': 0, 'fin': 0, 'psh': 0, 'ack': 0,
            'sizes': [], 'iats': [], 'last_pkt_time': time.time(),
            'src_bytes': 0, 'dst_bytes': 0,
        })

        def flush_flow(key, flow_info, src_ip, dst_ip):
            """Convert accumulated packets into a flow and analyze."""
            dur = (time.time() - flow_info['start']) * 1000
            pkts = flow_info['packets']
            sizes = flow_info['sizes'] if flow_info['sizes'] else [0]
            iats_ms = [x * 1000 for x in flow_info['iats']] if flow_info['iats'] else [0]

            import numpy as np
            flow_data = {
                'timestamp': datetime.now().isoformat(),
                'src_ip': src_ip,
                'dst_ip': dst_ip,
                'src_port': flow_info['src_port'],
                'dst_port': flow_info['dst_port'],
                'protocol': flow_info['protocol'],
                'application_name': '',
                'application_category_name': '',
                'bidirectional_duration_ms': dur,
                'bidirectional_packets': pkts,
                'bidirectional_bytes': flow_info['bytes'],
                'src2dst_bytes': flow_info['src_bytes'],
                'dst2src_bytes': flow_info['dst_bytes'],
                'bidirectional_mean_ps': float(np.mean(sizes)),
                'bidirectional_stddev_ps': float(np.std(sizes)),
                'bidirectional_max_ps': float(np.max(sizes)),
                'bidirectional_min_ps': float(np.min(sizes)),
                'bidirectional_mean_piat_ms': float(np.mean(iats_ms)),
                'bidirectional_stddev_piat_ms': float(np.std(iats_ms)),
                'bidirectional_syn_packets': flow_info['syn'],
                'bidirectional_rst_packets': flow_info['rst'],
                'bidirectional_fin_packets': flow_info['fin'],
                'bidirectional_psh_packets': flow_info['psh'],
                'bidirectional_ack_packets': flow_info['ack'],
                'is_suspicious': False,
                'threat_type': None,
                'size': flow_info['bytes'],
            }

            self.captured_packets.append(flow_data)
            self.stats['total_flows'] += 1
            self.threat_engine.analyze_flow(flow_data)

            if len(self.captured_packets) > 1000:
                self.captured_packets = self.captured_packets[-500:]

        def process_packet(pkt):
            if not self.is_monitoring:
                return
            try:
                if not hasattr(pkt, 'ip'):
                    return

                src_ip = pkt.ip.src
                dst_ip = pkt.ip.dst
                pkt_size = int(pkt.length)
                now = time.time()

                if hasattr(pkt, 'tcp'):
                    proto = 6
                    src_port = int(pkt.tcp.srcport)
                    dst_port = int(pkt.tcp.dstport)
                    flags = int(pkt.tcp.flags, 16) if pkt.tcp.flags else 0
                elif hasattr(pkt, 'udp'):
                    proto = 17
                    src_port = int(pkt.udp.srcport)
                    dst_port = int(pkt.udp.dstport)
                    flags = 0
                else:
                    proto = 1 if hasattr(pkt, 'icmp') else 0
                    src_port = 0
                    dst_port = 0
                    flags = 0

                key = (src_ip, dst_ip, src_port, dst_port, proto)
                flow = ip_flows[key]
                flow['packets'] += 1
                flow['bytes'] += pkt_size
                flow['src_port'] = src_port
                flow['dst_port'] = dst_port
                flow['protocol'] = proto
                flow['sizes'].append(pkt_size)
                flow['src_bytes'] += pkt_size

                iat = now - flow['last_pkt_time']
                if flow['packets'] > 1:
                    flow['iats'].append(iat)
                flow['last_pkt_time'] = now

                # TCP flags
                is_pure_syn = False
                if proto == 6:
                    if flags & 0x02: flow['syn'] += 1
                    if flags & 0x04: flow['rst'] += 1
                    if flags & 0x01: flow['fin'] += 1
                    if flags & 0x08: flow['psh'] += 1
                    if flags & 0x10: flow['ack'] += 1
                    # Pure SYN (not SYN-ACK): first packet of a new connection
                    is_pure_syn = bool(flags & 0x02) and not bool(flags & 0x10)

                self.stats['total_packets'] += 1
                if proto == 6: self.stats['tcp_count'] += 1
                elif proto == 17: self.stats['udp_count'] += 1
                elif proto == 1: self.stats['icmp_count'] += 1

                # ---- Rate-Based Detection (per-packet, real-time) ----
                # Runs on every pure SYN packet. Two separate detectors:
                #  1. Port Scan  — many DISTINCT dst_ports from same src_ip (nmap)
                #  2. SYN Flood  — many SYN packets to SAME dst_ip (hping3 --flood)
                if is_pure_syn and dst_port > 0:
                    # Port Scan detector
                    scan_result = self.threat_engine.check_port_scan(
                        src_ip, dst_ip, dst_port
                    )
                    if scan_result:
                        self.stats['suspicious_count'] += 1

                    # SYN Flood detector (hping3 --flood, scapy SYN flood)
                    flood_result = self.threat_engine.check_syn_flood(
                        src_ip, dst_ip, dst_port
                    )
                    if flood_result:
                        self.stats['suspicious_count'] += 1

                # Immediately add a packet entry for real-time dashboard display
                proto_name = {6: 'TCP', 17: 'UDP', 1: 'ICMP'}.get(proto, f'Proto-{proto}')
                pkt_entry = {
                    'timestamp': datetime.now().isoformat(),
                    'src_ip': src_ip,
                    'dst_ip': dst_ip,
                    'src_port': src_port,
                    'dst_port': dst_port,
                    'protocol': proto,
                    'protocol_name': proto_name,
                    'application_name': '',
                    'application_category_name': '',
                    'bidirectional_duration_ms': (now - flow['start']) * 1000,
                    'bidirectional_packets': flow['packets'],
                    'bidirectional_bytes': flow['bytes'],
                    'src2dst_bytes': flow['src_bytes'],
                    'dst2src_bytes': flow['dst_bytes'],
                    'bidirectional_mean_ps': (flow['bytes'] / max(flow['packets'], 1)),
                    'bidirectional_stddev_ps': (
                        (sum((s - flow['bytes'] / max(flow['packets'], 1))**2
                             for s in flow['sizes'])
                         / max(len(flow['sizes']) - 1, 1)) ** 0.5
                        if len(flow['sizes']) > 1 else
                        (flow['bytes'] / max(flow['packets'], 1)) * 0.1
                    ),
                    'bidirectional_max_ps': max(flow['sizes']) if flow['sizes'] else pkt_size,
                    'bidirectional_min_ps': min(flow['sizes']) if flow['sizes'] else pkt_size,
                    'bidirectional_mean_piat_ms': (
                        (sum(flow['iats']) / len(flow['iats'])) * 1000
                        if flow['iats'] else 0
                    ),
                    'bidirectional_stddev_piat_ms': (
                        (sum((x - sum(flow['iats']) / len(flow['iats']))**2
                             for x in flow['iats'])
                         / max(len(flow['iats']) - 1, 1)) ** 0.5 * 1000
                        if len(flow['iats']) > 1 else 0
                    ),
                    'bidirectional_syn_packets': flow['syn'],
                    'bidirectional_rst_packets': flow['rst'],
                    'bidirectional_fin_packets': flow['fin'],
                    'bidirectional_psh_packets': flow['psh'],
                    'bidirectional_ack_packets': flow['ack'],
                    'is_suspicious': False,
                    'threat_type': None,
                    'size': pkt_size,
                }
                self.captured_packets.append(pkt_entry)

                if len(self.captured_packets) > 1000:
                    self.captured_packets = self.captured_packets[-500:]

                # Phase-2 Fix C: Lower flush thresholds for 40% faster AI response.
                # Old: (elapsed>5s OR pkts>=15) AND pkts>=4
                # New: (elapsed>3s OR pkts>=10) AND pkts>=3
                elapsed = now - flow['start']
                if (elapsed > 3 or flow['packets'] >= 10) and flow['packets'] >= 3:
                    flush_flow(key, flow, src_ip, dst_ip)
                    del ip_flows[key]
                elif elapsed > 20:
                    # Force-flush stale flows (slow scans, long idle)
                    if flow['packets'] >= 2:
                        flush_flow(key, flow, src_ip, dst_ip)
                    if key in ip_flows:
                        del ip_flows[key]

            except Exception as e:
                print(f"[NetworkAnalyzer] Packet error: {e}")

        try:
            print(f"[NetworkAnalyzer] Starting PyShark capture on: {interface}")
            import asyncio
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)

            # Performance tuning for low-latency packet delivery:
            # - output_type='ek': faster JSON parsing vs default PDML (XML)
            # - use_json=True: avoid XML overhead
            # - include_raw=False: skip raw bytes we don't need
            capture = pyshark.LiveCapture(
                interface=interface,
                use_json=True,
                include_raw=False,
            )
            try:
                for packet in capture.sniff_continuously():
                    if not self.is_monitoring:
                        break
                    process_packet(packet)
            finally:
                if hasattr(capture, 'close'):
                    capture.close()
                if not loop.is_closed():
                    pending = asyncio.all_tasks(loop)
                    for task in pending:
                        task.cancel()
                    if pending:
                        loop.run_until_complete(asyncio.gather(*pending, return_exceptions=True))
                    loop.close()

        except Exception as e:
            print(f"[NetworkAnalyzer] PyShark capture error: {e}")
            self.is_monitoring = False
            self.threat_engine.is_active = False

    # ================================================================
    # Simulation Mode (generates flow-like data)
    # ================================================================
    def _simulate_traffic(self):
        """Simulate network traffic as flows for testing."""
        src_ips = [f'192.168.1.{i}' for i in range(1, 50)] + [f'10.0.0.{i}' for i in range(1, 30)]
        dst_ip = '10.0.0.1'

        while self.is_monitoring:
            is_suspicious = random.random() < 0.10  # 10% suspicious

            if is_suspicious:
                flow = self._generate_suspicious_flow(src_ips, dst_ip)
                self.stats['suspicious_count'] += 1
            else:
                flow = self._generate_normal_flow(src_ips, dst_ip)

            self.captured_packets.append(flow)
            self.stats['total_packets'] += flow.get('bidirectional_packets', 1)
            self.stats['total_flows'] += 1

            proto = flow.get('protocol', 6)
            if proto == 6: self.stats['tcp_count'] += 1
            elif proto == 17: self.stats['udp_count'] += 1
            elif proto == 1: self.stats['icmp_count'] += 1
            else: self.stats['other_count'] += 1

            self.threat_engine.analyze_flow(flow)

            if len(self.captured_packets) > 1000:
                self.captured_packets = self.captured_packets[-500:]

            time.sleep(random.uniform(0.5, 2.0))

    def _generate_normal_flow(self, src_ips, dst_ip):
        """Generate a normal-looking network flow."""
        profile = random.choice(['http', 'https', 'dns', 'stream', 'bg'])

        src_ip = random.choice(src_ips)

        if profile == 'http':
            pkts = random.randint(8, 100)
            dur = random.uniform(500, 30000)
            s2d = random.randint(200, 20000)
            d2s = random.randint(5000, 200000)
            dst_port = 80
            proto = 6
        elif profile == 'https':
            pkts = random.randint(10, 200)
            dur = random.uniform(1000, 60000)
            s2d = random.randint(500, 30000)
            d2s = random.randint(10000, 500000)
            dst_port = 443
            proto = 6
        elif profile == 'dns':
            pkts = random.randint(2, 4)
            dur = random.uniform(10, 200)
            s2d = random.randint(40, 150)
            d2s = random.randint(60, 400)
            dst_port = 53
            proto = 17
        elif profile == 'stream':
            pkts = random.randint(200, 5000)
            dur = random.uniform(30000, 300000)
            s2d = random.randint(1000, 5000)
            d2s = random.randint(500000, 10000000)
            dst_port = 443
            proto = 6
        else:  # bg
            pkts = random.randint(1, 4)
            dur = random.uniform(5, 100)
            s2d = random.randint(30, 200)
            d2s = random.randint(30, 200)
            dst_port = random.choice([123, 1900, 5353, 137])
            proto = 17

        total = s2d + d2s
        mean_ps = total / max(pkts, 1)

        return {
            'timestamp': datetime.now().isoformat(),
            'src_ip': src_ip,
            'dst_ip': dst_ip,
            'src_port': random.randint(1024, 65535),
            'dst_port': dst_port,
            'protocol': proto,
            'application_name': random.choice(['TLS.Google', 'DNS', 'TLS.YouTube', 'HTTP.Google', 'NTP']),
            'application_category_name': 'Web',
            'bidirectional_duration_ms': dur,
            'bidirectional_packets': pkts,
            'bidirectional_bytes': total,
            'src2dst_bytes': s2d,
            'dst2src_bytes': d2s,
            'bidirectional_mean_ps': mean_ps,
            'bidirectional_stddev_ps': random.uniform(50, 300),
            'bidirectional_max_ps': min(mean_ps + random.uniform(100, 500), 1500),
            'bidirectional_min_ps': max(mean_ps - random.uniform(100, 300), 40),
            'bidirectional_mean_piat_ms': dur / max(pkts, 1),
            'bidirectional_stddev_piat_ms': random.uniform(1, 100),
            'bidirectional_syn_packets': 1 if proto == 6 else 0,
            'bidirectional_rst_packets': 0,
            'bidirectional_fin_packets': random.choice([1, 2]) if proto == 6 else 0,
            'bidirectional_psh_packets': random.randint(0, pkts // 3),
            'bidirectional_ack_packets': random.randint(pkts // 3, pkts) if proto == 6 else 0,
            'is_suspicious': False,
            'threat_type': None,
            'size': total,
        }

    def _generate_suspicious_flow(self, src_ips, dst_ip):
        """Generate a suspicious flow for testing."""
        attack_type = random.choice(['DoS/DDoS', 'Port Scan', 'Brute Force', 'Malware'])
        src_ip = random.choice(src_ips)

        if attack_type == 'DoS/DDoS':
            pkts = random.randint(500, 10000)
            dur = random.uniform(100, 5000)
            s2d = pkts * random.randint(40, 80)
            d2s = random.randint(0, 500)
            dst_port = random.choice([80, 443])
            proto = 6
            mean_ps = 54
            stddev_ps = random.uniform(0, 5)
        elif attack_type == 'Port Scan':
            pkts = random.randint(1, 3)
            dur = random.uniform(0, 100)
            s2d = random.randint(40, 80)
            d2s = random.randint(0, 60)
            dst_port = random.randint(1, 1024)
            proto = 6
            mean_ps = 50
            stddev_ps = random.uniform(0, 10)
        elif attack_type == 'Brute Force':
            pkts = random.randint(4, 15)
            dur = random.uniform(100, 3000)
            s2d = random.randint(200, 1500)
            d2s = random.randint(100, 1000)
            dst_port = random.choice([22, 3389, 21])
            proto = 6
            mean_ps = (s2d + d2s) / pkts
            stddev_ps = random.uniform(20, 80)
        else:  # Malware
            pkts = random.randint(10, 50)
            dur = random.uniform(5000, 60000)
            s2d = random.randint(500000, 5000000)
            d2s = random.randint(200, 3000)
            dst_port = random.choice([4444, 8888, 9999, 1337])
            proto = 6
            mean_ps = (s2d + d2s) / pkts
            stddev_ps = random.uniform(50, 200)

        total = s2d + d2s

        return {
            'timestamp': datetime.now().isoformat(),
            'src_ip': src_ip,
            'dst_ip': dst_ip,
            'src_port': random.randint(1024, 65535),
            'dst_port': dst_port,
            'protocol': proto,
            'application_name': '',
            'application_category_name': '',
            'bidirectional_duration_ms': dur,
            'bidirectional_packets': pkts,
            'bidirectional_bytes': total,
            'src2dst_bytes': s2d,
            'dst2src_bytes': d2s,
            'bidirectional_mean_ps': mean_ps,
            'bidirectional_stddev_ps': stddev_ps,
            'bidirectional_max_ps': min(mean_ps + stddev_ps * 2, 1500),
            'bidirectional_min_ps': max(mean_ps - stddev_ps, 40),
            'bidirectional_mean_piat_ms': dur / max(pkts, 1),
            'bidirectional_stddev_piat_ms': random.uniform(0, 5),
            'bidirectional_syn_packets': random.randint(1, pkts) if attack_type in ('DoS/DDoS', 'Port Scan') else 1,
            'bidirectional_rst_packets': random.randint(0, pkts // 2) if attack_type == 'Port Scan' else 0,
            'bidirectional_fin_packets': 0,
            'bidirectional_psh_packets': random.randint(0, pkts // 2) if attack_type in ('DoS/DDoS', 'Malware') else 0,
            'bidirectional_ack_packets': random.randint(0, pkts // 3),
            'is_suspicious': True,
            'threat_type': attack_type,
            'size': total,
        }
