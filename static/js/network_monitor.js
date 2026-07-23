/**
 * Enterprise Network Monitor - Real-time JavaScript Controller
 */

let nmPollingInterval = null;
let bandwidthChart = null;
let protocolChart = null;
let monitorStartTime = null;
let prevDetectionCount = 0;

// Severity colors map
const SEVERITY_COLORS = {
    critical: '#ff0040',
    high: '#ff6600',
    medium: '#ffaa00',
    low: '#00d4ff'
};
const SEVERITY_ICONS = {
    critical: 'fa-skull-crossbones',
    high: 'fa-exclamation-triangle',
    medium: 'fa-exclamation-circle',
    low: 'fa-info-circle'
};
const SEVERITY_AR = {
    critical: 'Critical',
    high: 'High',
    medium: 'Medium',
    low: 'Low'
};

// ============================================================
// Initialization
// ============================================================
document.addEventListener('DOMContentLoaded', function () {
    initCharts();
    // Check initial monitoring state
    fetch('/api/stats', { cache: 'no-store' })
        .then(r => r.json())
        .then(data => {
            if (data.monitoring) {
                activateMonitorUI();
                startPolling();
            } else {
                deactivateMonitorUI();
            }
        })
        .catch(() => { });
});

function initCharts() {
    // Bandwidth Area Chart
    const bwCtx = document.getElementById('bandwidthChart');
    if (bwCtx) {
        bandwidthChart = new Chart(bwCtx.getContext('2d'), {
            type: 'line',
            data: {
                labels: [],
                datasets: [
                    {
                        label: 'Bytes/s',
                        data: [],
                        borderColor: '#00d4ff',
                        backgroundColor: 'rgba(0, 212, 255, 0.1)',
                        borderWidth: 2,
                        fill: true,
                        tension: 0.4,
                        pointRadius: 0,
                    },
                    {
                        label: 'Packets/s',
                        data: [],
                        borderColor: '#00ff88',
                        backgroundColor: 'rgba(0, 255, 136, 0.05)',
                        borderWidth: 2,
                        fill: true,
                        tension: 0.4,
                        pointRadius: 0,
                    }
                ]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                scales: {
                    x: {
                        display: true,
                        grid: { color: 'rgba(255,255,255,0.05)' },
                        ticks: { color: '#888', maxTicksLimit: 10, font: { size: 10 } }
                    },
                    y: {
                        display: true,
                        grid: { color: 'rgba(255,255,255,0.05)' },
                        ticks: { color: '#888', font: { size: 10 } }
                    }
                },
                plugins: {
                    legend: {
                        labels: { color: '#aaa', font: { size: 11, family: 'Inter' } }
                    }
                },
                animation: { duration: 300 }
            }
        });
    }

    // Protocol Doughnut Chart
    const protoCtx = document.getElementById('protocolChart');
    if (protoCtx) {
        protocolChart = new Chart(protoCtx.getContext('2d'), {
            type: 'doughnut',
            data: {
                labels: ['TCP', 'UDP', 'ICMP', 'Other'],
                datasets: [{
                    data: [0, 0, 0, 0],
                    backgroundColor: ['#00d4ff', '#00ff88', '#ffaa00', '#ff3366'],
                    borderColor: 'rgba(0,0,0,0.3)',
                    borderWidth: 2,
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                cutout: '65%',
                plugins: {
                    legend: {
                        position: 'bottom',
                        labels: { color: '#aaa', padding: 12, font: { size: 11, family: 'Inter' } }
                    }
                },
                animation: { duration: 400 }
            }
        });
    }
}

// ============================================================
// Monitoring Toggle
// ============================================================
function activateMonitorUI() {
    const bar = document.getElementById('monitorStatusBar');
    const dot = bar?.querySelector('.msb-dot');
    const text = document.getElementById('msbStatusText');
    const btn = document.getElementById('msbToggleBtn');
    const icon = document.getElementById('msbToggleIcon');
    const btnText = document.getElementById('msbToggleText');
    const badge = document.getElementById('trafficLiveBadge');

    if (bar) bar.classList.add('active');
    if (text) text.textContent = 'Active Monitoring';
    if (btn) btn.classList.add('active');
    if (icon) icon.className = 'fas fa-stop';
    if (btnText) btnText.textContent = 'Stop Monitoring';
    if (badge) badge.classList.add('active');

    monitorStartTime = monitorStartTime || Date.now();
    updateUptime();
    setInterval(updateUptime, 1000);

    // Also update main.js UI if available
    if (typeof updateMonitoringUI === 'function') {
        updateMonitoringUI(true);
    }
}

function deactivateMonitorUI() {
    const bar = document.getElementById('monitorStatusBar');
    const text = document.getElementById('msbStatusText');
    const btn = document.getElementById('msbToggleBtn');
    const icon = document.getElementById('msbToggleIcon');
    const btnText = document.getElementById('msbToggleText');
    const badge = document.getElementById('trafficLiveBadge');

    if (bar) bar.classList.remove('active');
    if (text) text.textContent = 'Inactive';
    if (btn) btn.classList.remove('active');
    if (icon) icon.className = 'fas fa-play';
    if (btnText) btnText.textContent = 'Start Monitoring';
    if (badge) badge.classList.remove('active');
    monitorStartTime = null;

    if (typeof updateMonitoringUI === 'function') {
        updateMonitoringUI(false);
    }
}

function updateUptime() {
    if (!monitorStartTime) return;
    const elapsed = Math.floor((Date.now() - monitorStartTime) / 1000);
    const h = String(Math.floor(elapsed / 3600)).padStart(2, '0');
    const m = String(Math.floor((elapsed % 3600) / 60)).padStart(2, '0');
    const s = String(elapsed % 60).padStart(2, '0');
    const el = document.getElementById('monitorUptime');
    if (el) el.textContent = `${h}:${m}:${s}`;
}

// Override toggleMonitoring for this page
const _origToggle = typeof toggleMonitoring === 'function' ? toggleMonitoring : null;
window.toggleMonitoring = function () {
    if (typeof isMonitoring !== 'undefined' && isMonitoring) {
        // Stop
        fetch('/api/stop_monitoring', { method: 'POST' })
            .then(r => r.json())
            .then(data => {
                if (typeof isMonitoring !== 'undefined') isMonitoring = false;
                deactivateMonitorUI();
                stopPolling();
                showToast('Enterprise monitoring stopped', 'warning');
            })
            .catch(() => showToast('Error stopping monitoring', 'error'));
    } else {
        // Start
        fetch('/api/start_monitoring', { method: 'POST' })
            .then(r => r.json())
            .then(data => {
                if (data.status === 'started' || data.status === 'already_running') {
                    if (typeof isMonitoring !== 'undefined') isMonitoring = true;
                    activateMonitorUI();
                    startPolling();
                    showToast('🛡️ Enterprise monitoring started with auto-detection', 'success');
                }
            })
            .catch(() => showToast('Error starting monitoring', 'error'));
    }
};

// ============================================================
// Real-time Polling
// ============================================================
function startPolling() {
    if (nmPollingInterval) clearInterval(nmPollingInterval);
    fetchMonitorData();
    nmPollingInterval = setInterval(fetchMonitorData, 2000);
}

function stopPolling() {
    if (nmPollingInterval) {
        clearInterval(nmPollingInterval);
        nmPollingInterval = null;
    }
}

function fetchMonitorData() {
    fetch('/api/network_monitor/stats')
        .then(r => r.json())
        .then(data => {
            updateStatusBar(data);
            updateTrafficTable(data);
            updateBandwidthChart(data);
            updateProtocolChart(data);
            updateThreatTimeline(data);
            updateBlockedList(data);
            updateTopTalkers(data);
            checkNewThreats(data);
        })
        .catch(err => console.log('Monitor fetch error:', err));
}

// ============================================================
// UI Update Functions
// ============================================================
function updateStatusBar(data) {
    const summary = data.summary || {};
    const stats = data.stats || {};

    setTextContent('msbPackets', summary.current_pps || 0);
    setTextContent('msbBandwidth', ((summary.current_bandwidth || 0) / 1024).toFixed(1));
    setTextContent('msbThreats', summary.total_detections || 0);
    setTextContent('msbBlocked', summary.total_auto_blocks || 0);
}

function updateTrafficTable(data) {
    const tbody = document.getElementById('trafficTableBody');
    if (!tbody || !data.recent_packets || data.recent_packets.length === 0) return;

    const packets = data.recent_packets.slice(-15).reverse();
    tbody.innerHTML = packets.map(pkt => {
        const isThreat = pkt.is_suspicious;
        const rowClass = isThreat ? 'nm-row-threat' : '';
        const time = pkt.timestamp ? pkt.timestamp.split('T')[1]?.substring(0, 8) || '--' : '--';
        return `
            <tr class="${rowClass}">
                <td class="nm-cell-time">${time}</td>
                <td class="nm-cell-ip">${pkt.src_ip || '?'}</td>
                <td class="nm-cell-ip">${pkt.dst_ip || '?'}:${pkt.dst_port || '?'}</td>
                <td><span class="nm-proto-badge nm-proto-${String(pkt.protocol_name || pkt.protocol || 'TCP').toLowerCase()}">${pkt.protocol_name || pkt.protocol || 'TCP'}</span></td>
                <td>${pkt.size || 0} B</td>
                <td>${isThreat
                ? `<span class="nm-status-threat"><i class="fas fa-exclamation-triangle"></i> ${pkt.threat_type || 'Suspicious'}</span>`
                : '<span class="nm-status-clean"><i class="fas fa-check"></i></span>'
            }</td>
            </tr>
        `;
    }).join('');
}

function updateBandwidthChart(data) {
    if (!bandwidthChart || !data.bandwidth_history) return;
    const bw = data.bandwidth_history;

    bandwidthChart.data.labels = bw.map(b => b.timestamp);
    bandwidthChart.data.datasets[0].data = bw.map(b => b.bytes_per_sec);
    bandwidthChart.data.datasets[1].data = bw.map(b => b.packets_per_sec);
    bandwidthChart.update('none');
}

function updateProtocolChart(data) {
    if (!protocolChart || !data.stats) return;
    const s = data.stats;
    protocolChart.data.datasets[0].data = [
        s.tcp_count || 0,
        s.udp_count || 0,
        s.icmp_count || 0,
        s.other_count || 0,
    ];
    protocolChart.update('none');
}

function updateThreatTimeline(data) {
    const container = document.getElementById('threatTimeline');
    if (!container) return;

    const events = data.detection_events || [];
    setTextContent('threatCount', events.length);

    if (events.length === 0) {
        container.innerHTML = `
            <div class="nm-empty-state">
                <i class="fas fa-shield-alt"></i>
                <p>No threats detected yet</p>
            </div>
        `;
        return;
    }

    const reversed = [...events].reverse().slice(0, 20);
    container.innerHTML = reversed.map(ev => {
        const color = SEVERITY_COLORS[ev.severity] || '#ffaa00';
        const icon = SEVERITY_ICONS[ev.severity] || 'fa-exclamation-circle';
        const time = ev.timestamp ? ev.timestamp.split('T')[1]?.substring(0, 8) || '' : '';
        return `
            <div class="nm-timeline-item" style="border-right-color: ${color}">
                <div class="nm-timeline-icon" style="color: ${color}"><i class="fas ${icon}"></i></div>
                <div class="nm-timeline-content">
                    <div class="nm-timeline-header">
                        <span class="nm-timeline-type">${ev.threat_type || 'Unknown'}</span>
                        <span class="nm-severity-pill" style="background: ${color}22; color: ${color}; border: 1px solid ${color}44">
                            ${SEVERITY_AR[ev.severity] || ev.severity}
                        </span>
                    </div>
                    <div class="nm-timeline-meta">
                        <span><i class="fas fa-network-wired"></i> ${ev.src_ip}</span>
                        <span><i class="fas fa-bullseye"></i> ${ev.confidence}%</span>
                        <span><i class="fas fa-clock"></i> ${time}</span>
                    </div>
                    <div class="nm-timeline-desc">${ev.description || ''}</div>
                    ${ev.severity === 'critical' || ev.severity === 'high'
                ? `<div class="nm-timeline-action"><i class="fas fa-ban"></i> Auto-blocked</div>`
                : ''}
                </div>
            </div>
        `;
    }).join('');
}

function updateBlockedList(data) {
    const container = document.getElementById('blockedItems');
    if (!container) return;

    const blocked = data.blocked_ips || [];
    setTextContent('blockedCount', blocked.length);

    if (blocked.length === 0) {
        container.innerHTML = `
            <div class="nm-empty-state">
                <i class="fas fa-check-circle"></i>
                <p>No blocked IPs</p>
            </div>
        `;
        return;
    }

    container.innerHTML = blocked.map(b => `
        <div class="nm-blocked-item">
            <div class="nm-blocked-icon"><i class="fas fa-ban"></i></div>
            <div class="nm-blocked-info">
                <span class="nm-blocked-ip">${b.ip_address}</span>
                <span class="nm-blocked-reason">${(b.reason || 'Auto-blocked').substring(0, 60)}...</span>
            </div>
            <button class="nm-btn-unblock" onclick="unblockIP('${b.ip_address}')">
                <i class="fas fa-unlock"></i>
            </button>
        </div>
    `).join('');
}

function updateTopTalkers(data) {
    const container = document.getElementById('topTalkersList');
    if (!container) return;

    const talkers = data.top_talkers || [];
    if (talkers.length === 0) {
        container.innerHTML = `
            <div class="nm-empty-state">
                <i class="fas fa-network-wired"></i>
                <p>No data yet</p>
            </div>
        `;
        return;
    }

    const maxCount = talkers[0]?.count || 1;
    container.innerHTML = talkers.map(t => {
        const pct = Math.round((t.count / maxCount) * 100);
        const hasThreat = t.threats > 0;
        return `
            <div class="nm-talker-item ${hasThreat ? 'nm-talker-threat' : ''}">
                <div class="nm-talker-header">
                    <span class="nm-talker-ip">
                        ${hasThreat ? '<i class="fas fa-exclamation-triangle" style="color:#ff3366"></i> ' : ''}
                        ${t.ip}
                    </span>
                    <span class="nm-talker-count">${t.count} conn</span>
                </div>
                <div class="nm-talker-bar">
                    <div class="nm-talker-bar-fill ${hasThreat ? 'threat' : ''}" style="width: ${pct}%"></div>
                </div>
                <div class="nm-talker-meta">
                    <span>${(t.bytes / 1024).toFixed(1)} KB</span>
                    ${hasThreat ? `<span class="nm-talker-threats">${t.threats} threats</span>` : ''}
                </div>
            </div>
        `;
    }).join('');
}

// ============================================================
// New Threat Alert
// ============================================================
function checkNewThreats(data) {
    const events = data.detection_events || [];
    if (events.length > prevDetectionCount && prevDetectionCount > 0) {
        const newEvents = events.slice(prevDetectionCount);
        newEvents.forEach(ev => {
            if (ev.severity === 'critical' || ev.severity === 'high') {
                showToast(
                    `🚨 ${SEVERITY_AR[ev.severity]} Threat: ${ev.threat_type} from ${ev.src_ip}`,
                    'error'
                );
                // Browser notification
                if (Notification.permission === 'granted') {
                    new Notification('⚠️ CyberIDS - Threat Detected', {
                        body: `${ev.threat_type} from ${ev.src_ip} (${ev.confidence}% confidence)`,
                        icon: '/static/img/logo.png'
                    });
                }
            }
        });
    }
    prevDetectionCount = events.length;

    // Request notification permission
    if (Notification.permission === 'default') {
        Notification.requestPermission();
    }
}

// ============================================================
// Utility
// ============================================================
function setTextContent(id, value) {
    const el = document.getElementById(id);
    if (el) el.textContent = value;
}
