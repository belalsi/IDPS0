/**
 * Cyber Attack Detection System - Chart.js Configurations
 * Dashboard and Reports Charts
 */

// Chart.js Global Defaults
Chart.defaults.color = '#8b8ca7';
Chart.defaults.borderColor = 'rgba(255,255,255,0.06)';
Chart.defaults.font.family = "'Inter', 'Cairo', sans-serif";
Chart.defaults.plugins.legend.labels.usePointStyle = true;
Chart.defaults.plugins.legend.labels.padding = 15;

// Color palette
const COLORS = {
    cyan: '#00d4ff', blue: '#0066ff', green: '#00ff88', red: '#ff3366',
    orange: '#ffaa00', purple: '#a855f7', pink: '#ff0066', yellow: '#ffcc00',
    teal: '#00ccaa'
};

const BG_COLORS = [
    'rgba(0,212,255,0.7)', 'rgba(255,51,102,0.7)', 'rgba(255,170,0,0.7)',
    'rgba(0,255,136,0.7)', 'rgba(168,85,247,0.7)', 'rgba(0,102,255,0.7)',
    'rgba(255,0,102,0.7)', 'rgba(255,204,0,0.7)', 'rgba(0,204,170,0.7)'
];

// ============================================================
// Dashboard Charts
// ============================================================
function initDashboardCharts(attackData, severityData) {
    // Attack Types Doughnut Chart
    const attackCtx = document.getElementById('attackTypesChart');
    if (attackCtx && attackData) {
        new Chart(attackCtx, {
            type: 'doughnut',
            data: {
                labels: attackData.map(a => a.name_en || a.name_ar),
                datasets: [{
                    data: attackData.map(a => a.count),
                    backgroundColor: attackData.map((a, i) => a.color_code || BG_COLORS[i % BG_COLORS.length]),
                    borderColor: 'rgba(15,19,53,0.8)',
                    borderWidth: 2,
                    hoverOffset: 10
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                cutout: '65%',
                plugins: {
                    legend: { position: 'bottom', labels: { font: { size: 11 } } },
                    tooltip: {
                        backgroundColor: 'rgba(15,19,53,0.95)',
                        borderColor: 'rgba(0,212,255,0.2)',
                        borderWidth: 1,
                        padding: 12,
                        bodyFont: { family: "'Cairo', sans-serif" }
                    }
                }
            }
        });
    }

    // Severity Distribution Bar Chart
    const severityCtx = document.getElementById('severityChart');
    if (severityCtx && severityData) {
        const severityColors = {
            'critical': '#ff3366', 'high': '#ffaa00',
            'medium': '#00d4ff', 'low': '#00ff88'
        };
        const severityLabels = {
            'critical': 'Critical', 'high': 'High',
            'medium': 'Medium', 'low': 'Low'
        };

        new Chart(severityCtx, {
            type: 'bar',
            data: {
                labels: severityData.map(s => severityLabels[s.severity] || s.severity),
                datasets: [{
                    label: 'Threat Count',
                    data: severityData.map(s => s.count),
                    backgroundColor: severityData.map(s => (severityColors[s.severity] || '#00d4ff') + '40'),
                    borderColor: severityData.map(s => severityColors[s.severity] || '#00d4ff'),
                    borderWidth: 2,
                    borderRadius: 8,
                    borderSkipped: false
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: { legend: { display: false } },
                scales: {
                    y: { beginAtZero: true, grid: { color: 'rgba(255,255,255,0.03)' }, ticks: { stepSize: 1 } },
                    x: { grid: { display: false } }
                }
            }
        });
    }
}

// ============================================================
// Reports Charts
// ============================================================
function initReportCharts(dailyData, topIPsData) {
    // Daily Threats Line Chart
    const dailyCtx = document.getElementById('dailyThreatsChart');
    if (dailyCtx && dailyData) {
        const labels = dailyData.map(d => {
            const date = new Date(d.date);
            return `${date.getMonth() + 1}/${date.getDate()}`;
        });

        new Chart(dailyCtx, {
            type: 'line',
            data: {
                labels: labels.length > 0 ? labels : ['Today'],
                datasets: [{
                    label: 'Threats',
                    data: dailyData.length > 0 ? dailyData.map(d => d.count) : [0],
                    borderColor: COLORS.cyan,
                    backgroundColor: 'rgba(0,212,255,0.1)',
                    fill: true,
                    tension: 0.4,
                    pointBackgroundColor: COLORS.cyan,
                    pointBorderColor: '#151a3d',
                    pointBorderWidth: 2,
                    pointRadius: 5,
                    pointHoverRadius: 8
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: { legend: { display: false } },
                scales: {
                    y: { beginAtZero: true, grid: { color: 'rgba(255,255,255,0.03)' }, ticks: { stepSize: 1 } },
                    x: { grid: { display: false } }
                }
            }
        });
    }

    // Top IPs Horizontal Bar Chart
    const ipsCtx = document.getElementById('topIPsChart');
    if (ipsCtx && topIPsData) {
        const hasTopIps = topIPsData.length > 0;
        const topIpLabels = hasTopIps ? topIPsData.map(ip => ip.source_ip) : ['No data'];
        const topIpCounts = hasTopIps ? topIPsData.map(ip => ip.count) : [0];
        const topIpColors = hasTopIps
            ? topIPsData.map((_, i) => BG_COLORS[i % BG_COLORS.length])
            : ['rgba(139,140,167,0.25)'];

        new Chart(ipsCtx, {
            type: 'bar',
            data: {
                labels: topIpLabels,
                datasets: [{
                    label: 'Attack Count',
                    data: topIpCounts,
                    backgroundColor: topIpColors,
                    borderColor: topIpColors.map(color => color.replace('0.7', '1').replace('0.25', '0.55')),
                    borderWidth: 1,
                    borderRadius: 6
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                indexAxis: 'y',
                plugins: { legend: { display: false } },
                scales: {
                    x: { beginAtZero: true, grid: { color: 'rgba(255,255,255,0.03)' }, ticks: { stepSize: 1 } },
                    y: { grid: { display: false } }
                }
            }
        });
    }
}
