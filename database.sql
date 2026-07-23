-- =====================================================
-- AI-powered cyber intrusion detection and response system
-- AI-Powered Intrusion Detection & Response System
-- Database Schema for MySQL / phpMyAdmin
-- =====================================================

CREATE DATABASE IF NOT EXISTS cyber_ids CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
USE cyber_ids;

-- =====================================================
-- 1. Users
-- =====================================================
CREATE TABLE IF NOT EXISTS users (
    id INT AUTO_INCREMENT PRIMARY KEY,
    username VARCHAR(100) NOT NULL UNIQUE,
    password_hash VARCHAR(255) NOT NULL,
    full_name VARCHAR(200),
    email VARCHAR(200),
    role ENUM('admin', 'analyst', 'viewer') DEFAULT 'viewer',
    is_active TINYINT(1) DEFAULT 1,
    last_login DATETIME,
    login_attempts INT DEFAULT 0,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
) ENGINE=InnoDB;

-- Default admin user (password: admin123)
INSERT INTO users (username, password_hash, full_name, email, role) VALUES 
('admin', '$2b$12$LJ3m4ys3Lk0TSwMBfuCsLejZLVGnq8MnE9u5.VpREjMFWosvHKfS2', 'System Administrator', 'admin@cyberids.local', 'admin');

-- =====================================================
-- 2. Sessions
-- =====================================================
CREATE TABLE IF NOT EXISTS sessions (
    id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT NOT NULL,
    session_token VARCHAR(255) NOT NULL UNIQUE,
    ip_address VARCHAR(45),
    user_agent TEXT,
    is_active TINYINT(1) DEFAULT 1,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    expires_at DATETIME,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB;

-- =====================================================
-- 3. System Config
-- =====================================================
CREATE TABLE IF NOT EXISTS system_config (
    id INT AUTO_INCREMENT PRIMARY KEY,
    config_key VARCHAR(100) NOT NULL UNIQUE,
    config_value TEXT,
    description_ar VARCHAR(255),
    description_en VARCHAR(255),
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
) ENGINE=InnoDB;

INSERT INTO system_config (config_key, config_value, description_ar, description_en) VALUES
('monitoring_status', 'stopped', 'Monitoring Status', 'Monitoring Status'),
('auto_block', 'enabled', 'Auto Block', 'Auto Block'),
('alert_email', 'admin@cyberids.local', 'Alert Email', 'Alert Email'),
('max_threats_per_page', '50', 'Threats Per Page', 'Threats Per Page'),
('soc_mode', 'active', 'SOC Mode', 'SOC Mode');

-- =====================================================
-- 4. Attack Types
-- =====================================================
CREATE TABLE IF NOT EXISTS attack_types (
    id INT AUTO_INCREMENT PRIMARY KEY,
    name_en VARCHAR(100) NOT NULL,
    name_ar VARCHAR(100) NOT NULL,
    description_en TEXT,
    description_ar TEXT,
    severity ENUM('critical', 'high', 'medium', 'low') DEFAULT 'medium',
    color_code VARCHAR(7) DEFAULT '#ff3366',
    icon VARCHAR(50) DEFAULT 'fa-shield-alt'
) ENGINE=InnoDB;

INSERT INTO attack_types (name_en, name_ar, description_en, description_ar, severity, color_code, icon) VALUES
('DoS/DDoS', 'DoS/DDoS', 'Denial of Service attack flooding the network', 'Denial of Service attack flooding the network', 'critical', '#ff0040', 'fa-bomb'),
('SQL Injection', 'SQL Injection', 'Injecting malicious SQL queries into inputs', 'Injecting malicious SQL queries into inputs', 'critical', '#ff3366', 'fa-database'),
('Port Scan', 'Port Scan', 'Scanning open ports to find vulnerabilities', 'Scanning open ports to find vulnerabilities', 'medium', '#ffaa00', 'fa-search'),
('Phishing', 'Phishing', 'Fraudulent attempts to steal credentials', 'Fraudulent attempts to steal credentials', 'high', '#ff6600', 'fa-fish'),
('XSS', 'XSS', 'Cross-Site Scripting injection attacks', 'Cross-Site Scripting injection attacks', 'high', '#cc00ff', 'fa-code'),
('Brute Force', 'Brute Force', 'Repeated login attempts to guess passwords', 'Repeated login attempts to guess passwords', 'high', '#ff4444', 'fa-key'),
('Malware', 'Malware', 'Malicious software distribution or execution', 'Malicious software distribution or execution', 'critical', '#990000', 'fa-virus'),
('Command Injection', 'Command Injection', 'Injecting OS commands through application', 'Injecting OS commands through application', 'critical', '#ff0066', 'fa-terminal');

-- =====================================================
-- 5. Detected Threats
-- =====================================================
CREATE TABLE IF NOT EXISTS threats (
    id INT AUTO_INCREMENT PRIMARY KEY,
    source_ip VARCHAR(45) NOT NULL,
    destination_ip VARCHAR(45),
    source_port INT,
    destination_port INT,
    protocol VARCHAR(20),
    attack_type_id INT,
    severity ENUM('critical', 'high', 'medium', 'low') DEFAULT 'medium',
    confidence DECIMAL(5,2) DEFAULT 0.00,
    description TEXT,
    raw_data TEXT,
    status ENUM('active', 'blocked', 'resolved', 'investigating') DEFAULT 'active',
    detected_by ENUM('isolation_forest', 'xgboost', 'rule_based', 'ai_model', 'rate_based', 'manual') DEFAULT 'rule_based',
    response_action VARCHAR(100),
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    resolved_at DATETIME,
    FOREIGN KEY (attack_type_id) REFERENCES attack_types(id)
) ENGINE=InnoDB;

-- =====================================================
-- 6. Blocked IPs
-- =====================================================
CREATE TABLE IF NOT EXISTS blocked_ips (
    id INT AUTO_INCREMENT PRIMARY KEY,
    ip_address VARCHAR(45) NOT NULL,
    reason TEXT,
    blocked_by ENUM('auto', 'manual', 'system_auto') DEFAULT 'auto',
    threat_id INT,
    is_active TINYINT(1) DEFAULT 1,
    blocked_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    expires_at DATETIME,
    FOREIGN KEY (threat_id) REFERENCES threats(id)
) ENGINE=InnoDB;

-- =====================================================
-- 7. Payload Logs
-- =====================================================
CREATE TABLE IF NOT EXISTS payload_logs (
    id INT AUTO_INCREMENT PRIMARY KEY,
    source_ip VARCHAR(45),
    payload_type ENUM('sql_injection', 'xss', 'command_injection', 'other') DEFAULT 'other',
    payload_content TEXT NOT NULL,
    risk_score DECIMAL(5,2) DEFAULT 0.00,
    is_malicious TINYINT(1) DEFAULT 0,
    detection_details TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB;

-- =====================================================
-- 8. File Scans
-- =====================================================
CREATE TABLE IF NOT EXISTS file_scans (
    id INT AUTO_INCREMENT PRIMARY KEY,
    filename VARCHAR(255) NOT NULL,
    file_extension VARCHAR(20),
    file_size BIGINT,
    mime_type VARCHAR(100),
    is_malicious TINYINT(1) DEFAULT 0,
    risk_score DECIMAL(5,2) DEFAULT 0.00,
    scan_details TEXT,
    scanned_by VARCHAR(100),
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB;

-- =====================================================
-- 9. Link Scans
-- =====================================================
CREATE TABLE IF NOT EXISTS link_scans (
    id INT AUTO_INCREMENT PRIMARY KEY,
    url TEXT NOT NULL,
    domain VARCHAR(255),
    is_phishing TINYINT(1) DEFAULT 0,
    risk_score DECIMAL(5,2) DEFAULT 0.00,
    scan_details TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB;

-- =====================================================
-- 10. SOC Incidents
-- =====================================================
CREATE TABLE IF NOT EXISTS soc_incidents (
    id INT AUTO_INCREMENT PRIMARY KEY,
    incident_title VARCHAR(255) NOT NULL,
    incident_description TEXT,
    severity ENUM('critical', 'high', 'medium', 'low') DEFAULT 'medium',
    status ENUM('open', 'investigating', 'contained', 'resolved', 'closed') DEFAULT 'open',
    assigned_to VARCHAR(100),
    assigned_role ENUM('manager', 'advanced_analyst', 'operations_monitor') DEFAULT 'operations_monitor',
    threat_id INT,
    response_actions TEXT,
    timeline TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    resolved_at DATETIME,
    FOREIGN KEY (threat_id) REFERENCES threats(id)
) ENGINE=InnoDB;

-- =====================================================
-- 11. Network Monitor Logs
-- =====================================================
CREATE TABLE IF NOT EXISTS network_monitor_logs (
    id INT AUTO_INCREMENT PRIMARY KEY,
    source_ip VARCHAR(45),
    destination_ip VARCHAR(45),
    protocol VARCHAR(20),
    packet_size INT,
    threat_type VARCHAR(100),
    action_taken VARCHAR(50) DEFAULT 'detected',
    confidence DECIMAL(5,2) DEFAULT 0.00,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB;

-- =====================================================
-- Performance indexes
-- =====================================================
CREATE INDEX idx_threats_source_ip ON threats(source_ip);
CREATE INDEX idx_threats_severity ON threats(severity);
CREATE INDEX idx_threats_created ON threats(created_at);
CREATE INDEX idx_threats_status ON threats(status);
CREATE INDEX idx_blocked_ips_ip ON blocked_ips(ip_address);
CREATE INDEX idx_payload_logs_type ON payload_logs(payload_type);
CREATE INDEX idx_soc_incidents_status ON soc_incidents(status);
CREATE INDEX idx_soc_incidents_severity ON soc_incidents(severity);
CREATE INDEX idx_network_monitor_logs_created ON network_monitor_logs(created_at);
CREATE INDEX idx_network_monitor_logs_ip ON network_monitor_logs(source_ip);

-- =====================================================
-- Sample threat data
-- =====================================================
INSERT INTO threats (source_ip, destination_ip, source_port, destination_port, protocol, attack_type_id, severity, confidence, description, status, detected_by) VALUES
('192.168.1.105', '10.0.0.1', 54321, 80, 'TCP', 1, 'critical', 95.50, 'DDoS attack detected - SYN flood from multiple sources', 'blocked', 'xgboost'),
('10.0.0.50', '10.0.0.1', 43210, 3306, 'TCP', 2, 'critical', 98.20, 'SQL Injection attempt: UNION SELECT on login form', 'blocked', 'rule_based'),
('172.16.0.22', '10.0.0.1', 0, 0, 'TCP', 3, 'medium', 72.30, 'Sequential port scan detected on ports 1-1024', 'resolved', 'isolation_forest'),
('192.168.1.200', '10.0.0.1', 38901, 443, 'HTTPS', 4, 'high', 88.70, 'Phishing URL detected in HTTP request payload', 'active', 'xgboost'),
('10.0.0.75', '10.0.0.1', 55123, 80, 'TCP', 5, 'high', 91.40, 'XSS payload detected in form submission', 'blocked', 'rule_based'),
('192.168.1.150', '10.0.0.1', 0, 22, 'TCP', 6, 'high', 85.60, 'Brute force SSH login - 500+ attempts in 10 minutes', 'blocked', 'xgboost'),
('172.16.0.45', '10.0.0.1', 49876, 80, 'TCP', 7, 'critical', 94.10, 'Malware signature detected in uploaded file', 'investigating', 'isolation_forest'),
('10.0.0.90', '10.0.0.1', 41234, 80, 'TCP', 8, 'critical', 96.80, 'OS command injection via web application parameter', 'blocked', 'rule_based');

-- =====================================================
-- Sample SOC incident data
-- =====================================================
INSERT INTO soc_incidents (incident_title, incident_description, severity, status, assigned_to, assigned_role, threat_id, response_actions) VALUES
('DDoS attack on the main server', 'Denial of Service activity was detected from multiple source addresses.', 'critical', 'contained', 'SOC Manager', 'manager', 1, 'Source addresses were blocked and DDoS protection was enabled.'),
('SQL injection attempt', 'SQL injection activity was detected on the login page.', 'critical', 'resolved', 'Advanced Analyst', 'advanced_analyst', 2, 'The source IP was blocked and WAF rules were updated.'),
('Suspicious port scan', 'Sequential port scanning activity was detected.', 'medium', 'closed', 'Operations Analyst', 'operations_monitor', 3, 'The source was monitored and added to the watchlist.');
