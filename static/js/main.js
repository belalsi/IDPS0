/**
 * Cyber Attack Detection System - Main JavaScript
 * UI Interactivity, Monitoring Control, API Calls
 */

let isMonitoring = false;
let statsInterval = null;

// ============================================================
// Sidebar Toggle
// ============================================================
function toggleSidebar() {
    const sidebar = document.getElementById('sidebar');
    sidebar.classList.toggle('collapsed');
}

// ============================================================
// Monitoring Control
// ============================================================
function toggleMonitoring() {
    if (isMonitoring) {
        stopMonitoring();
    } else {
        startMonitoring();
    }
}

function startMonitoring() {
    fetch('/api/start_monitoring', { method: 'POST' })
        .then(r => r.json().then(data => ({ ok: r.ok, data })))
        .then(({ ok, data }) => {
            if (!ok || data.status === 'error') {
                showToast(data.message || 'Failed to start monitoring', 'error');
                return;
            }
            if (data.status === 'started' || data.status === 'already_running') {
                isMonitoring = true;
                updateMonitoringUI(true);
                startStatsPolling();
                showToast('Live monitoring started successfully', 'success');
            }
        })
        .catch(err => showToast('Error starting monitoring', 'error'));
}

function stopMonitoring() {
    fetch('/api/stop_monitoring', { method: 'POST' })
        .then(r => r.json())
        .then(data => {
            isMonitoring = false;
            updateMonitoringUI(false);
            stopStatsPolling();
            showToast('Monitoring stopped', 'warning');
        })
        .catch(err => showToast('Error stopping monitoring', 'error'));
}

function updateMonitoringUI(active) {
    const btn = document.getElementById('btnStartMonitor');
    const icon = document.getElementById('monitorIcon');
    const text = document.getElementById('monitorBtnText');
    const statusDot = document.querySelector('.status-dot');
    const statusText = document.getElementById('monStatusText');

    if (active) {
        if (btn) btn.classList.add('monitoring');
        if (icon) icon.className = 'fas fa-stop';
        if (text) text.textContent = 'Stop Monitoring';
        if (statusDot) { statusDot.className = 'status-dot active'; }
        if (statusText) { statusText.textContent = 'Active Monitoring'; }
    } else {
        if (btn) btn.classList.remove('monitoring');
        if (icon) icon.className = 'fas fa-play';
        if (text) text.textContent = 'Start Monitoring';
        if (statusDot) { statusDot.className = 'status-dot inactive'; }
        if (statusText) { statusText.textContent = 'Monitoring stopped'; }
    }

    // Update live indicator if exists
    const liveIndicator = document.getElementById('liveIndicator');
    const liveText = document.getElementById('liveText');
    if (liveIndicator) {
        liveIndicator.className = active ? 'live-indicator active' : 'live-indicator';
    }
    if (liveText) {
        liveText.textContent = active ? 'Live Monitoring' : 'Inactive';
    }
}

// ============================================================
// Real-time Stats Polling
// ============================================================
function startStatsPolling() {
    if (statsInterval) clearInterval(statsInterval);
    fetchStats();
    statsInterval = setInterval(fetchStats, 3000);
}

function stopStatsPolling() {
    if (statsInterval) {
        clearInterval(statsInterval);
        statsInterval = null;
    }
}

function fetchStats() {
    fetch('/api/stats')
        .then(r => r.json())
        .then(data => {
            updateStats(data);
            updatePacketFeed(data);
            updateAlertBadge(data);
        })
        .catch(err => console.log('Stats fetch error'));
}

function updateStats(data) {
    const els = {
        'totalPackets': data.stats?.total_packets || 0,
        'tcpCount': data.stats?.tcp_count || 0,
        'udpCount': data.stats?.udp_count || 0,
        'suspiciousCount': data.stats?.suspicious_count || 0,
    };
    for (const [id, val] of Object.entries(els)) {
        const el = document.getElementById(id);
        if (el) el.textContent = val;
    }
}

function updatePacketFeed(data) {
    const feed = document.getElementById('packetFeed');
    if (!feed || !data.recent_packets || data.recent_packets.length === 0) return;

    const packets = data.recent_packets.slice(-10).reverse();
    feed.innerHTML = packets.map(pkt => `
        <div class="feed-item ${pkt.is_suspicious ? 'suspicious' : ''}">
            <span class="feed-proto">${pkt.protocol || 'TCP'}</span>
            <span class="feed-ip">${pkt.src_ip || '?'}</span>
            <span class="feed-port">:${pkt.dst_port || '?'}</span>
            <span class="feed-size">${pkt.size || 0}B</span>
            ${pkt.is_suspicious ? `<span class="feed-threat">${pkt.threat_type || 'Suspicious'}</span>` : ''}
        </div>
    `).join('');
}

function updateAlertBadge(data) {
    const badge = document.getElementById('alertBadge');
    if (badge) {
        const count = data.active_alerts?.count || 0;
        badge.textContent = count;
        badge.style.display = count > 0 ? 'flex' : 'none';
    }
}

// ============================================================
// Clear Threats
// ============================================================
function clearThreats() {
    if (!confirm('Are you sure you want to delete all threat logs? This action cannot be undone and will remove associated SOC incidents.')) return;

    fetch('/api/clear_threats', {
        method: 'POST'
    })
        .then(r => r.json())
        .then(data => {
            showToast(data.message, data.status === 'success' ? 'success' : 'error');
            if (data.status === 'success') {
                setTimeout(() => location.reload(), 1000);
            }
        })
        .catch(err => showToast('Error clearing threats log', 'error'));
}

// ============================================================
// Block / Unblock IP
// ============================================================
function blockIP(ip, threatId) {
    if (!confirm(`Are you sure you want to block IP ${ip}?`)) return;

    fetch('/api/block_ip', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ip: ip, threat_id: threatId })
    })
        .then(r => r.json())
        .then(data => {
            showToast(data.message, 'success');
            setTimeout(() => location.reload(), 1000);
        })
        .catch(err => showToast('Error blocking IP', 'error'));
}

function unblockIP(ip) {
    if (!confirm(`Are you sure you want to unblock IP ${ip}?`)) return;

    fetch('/api/unblock_ip', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ip: ip })
    })
        .then(r => r.json())
        .then(data => {
            showToast(data.message, 'success');
            setTimeout(() => location.reload(), 1000);
        })
        .catch(err => showToast('Error unblocking IP', 'error'));
}

// ============================================================
// Notifications
// ============================================================
function toggleNotifications() {
    const panel = document.getElementById('notificationPanel');
    panel.classList.toggle('open');
    if (panel.classList.contains('open')) {
        loadAlerts();
    }
}

function loadAlerts() {
    const body = document.getElementById('notifBody');
    body.innerHTML = '<div class="notif-loading"><i class="fas fa-spinner fa-spin"></i> Loading...</div>';

    fetch('/api/alerts')
        .then(r => r.json())
        .then(data => {
            if (!data.alerts || data.alerts.length === 0) {
                body.innerHTML = '<div class="notif-empty"><i class="fas fa-check-circle"></i><br>No active alerts</div>';
                return;
            }

            const severityColors = {
                'critical': '#ff0040',
                'high': '#ff6600',
                'medium': '#ffaa00',
                'low': '#00d4ff'
            };
            const severityIcons = {
                'critical': 'fa-skull-crossbones',
                'high': 'fa-exclamation-triangle',
                'medium': 'fa-exclamation-circle',
                'low': 'fa-info-circle'
            };

            body.innerHTML = data.alerts.map(alert => {
                const color = severityColors[alert.severity] || '#ffaa00';
                const icon = alert.icon || severityIcons[alert.severity] || 'fa-shield-alt';
                return `
                    <div class="notif-item" onclick="window.location.href='/threats'" style="border-right: 3px solid ${color};">
                        <div class="notif-item-header">
                            <div class="notif-icon" style="color: ${color};">
                                <i class="fas ${icon}"></i>
                            </div>
                            <div class="notif-info">
                                <div class="notif-title">${alert.attack_name_en || alert.attack_name || 'Threat Detected'}</div>
                                <div class="notif-desc">${alert.description ? alert.description.substring(0, 80) + (alert.description.length > 80 ? '...' : '') : ''}</div>
                            </div>
                        </div>
                        <div class="notif-item-footer">
                            <span class="notif-severity" style="background: ${color}22; color: ${color}; border: 1px solid ${color}44;">
                                ${alert.severity_ar || alert.severity}
                            </span>
                            <span class="notif-ip"><i class="fas fa-network-wired"></i> ${alert.source_ip}</span>
                            <span class="notif-time"><i class="fas fa-clock"></i> ${alert.time_ago}</span>
                        </div>
                    </div>
                `;
            }).join('');
        })
        .catch(err => {
            body.innerHTML = '<div class="notif-empty"><i class="fas fa-times-circle"></i><br>Error loading alerts</div>';
        });
}

// ============================================================
// Toast Notifications
// ============================================================
function showToast(message, type = 'info') {
    const toast = document.createElement('div');
    toast.className = `toast toast-${type}`;
    toast.innerHTML = `
        <i class="fas fa-${type === 'success' ? 'check-circle' : type === 'error' ? 'times-circle' : 'info-circle'}"></i>
        <span>${message}</span>
    `;
    toast.style.cssText = `
        position: fixed; bottom: 20px; left: 20px; z-index: 9999;
        padding: 14px 22px; border-radius: 10px; display: flex; align-items: center; gap: 10px;
        font-family: 'Cairo', sans-serif; font-size: 0.9rem; animation: slideUp 0.3s ease;
        background: ${type === 'success' ? 'rgba(0,255,136,0.15)' : type === 'error' ? 'rgba(255,51,102,0.15)' : 'rgba(0,212,255,0.15)'};
        border: 1px solid ${type === 'success' ? 'rgba(0,255,136,0.3)' : type === 'error' ? 'rgba(255,51,102,0.3)' : 'rgba(0,212,255,0.3)'};
        color: ${type === 'success' ? '#00ff88' : type === 'error' ? '#ff3366' : '#00d4ff'};
        backdrop-filter: blur(10px);
    `;
    document.body.appendChild(toast);
    setTimeout(() => { toast.style.opacity = '0'; setTimeout(() => toast.remove(), 300); }, 3000);
}

// Add slideUp animation
const style = document.createElement('style');
style.textContent = `@keyframes slideUp{from{opacity:0;transform:translateY(20px)}to{opacity:1;transform:translateY(0)}}`;
document.head.appendChild(style);

// ============================================================
// Init - Check monitoring status on page load
// ============================================================
document.addEventListener('DOMContentLoaded', function () {
    // Check monitoring status
    fetch('/api/stats', { cache: 'no-store' })
        .then(r => r.json())
        .then(data => {
            if (data.monitoring) {
                isMonitoring = true;
                updateMonitoringUI(true);
                startStatsPolling();
            } else {
                isMonitoring = false;
                updateMonitoringUI(false);
            }
            // Update alert badge on load
            updateAlertBadge(data);
        })
        .catch(() => { });
});
