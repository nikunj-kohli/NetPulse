// NetPulse - Live Network Traffic Analyzer
// Frontend JavaScript Application

// WebSocket connection
let socket = null;

// Chart instances
let protocolChart = null;
let portsChart = null;

// Initialize application
document.addEventListener('DOMContentLoaded', () => {
    initializeWebSocket();
    setupEventListeners();
    initializeCharts();
    loadInitialData();
});

// Initialize WebSocket connection
function initializeWebSocket() {
    socket = io.connect(window.location.origin);
    
    socket.on('connect', () => {
        updateConnectionStatus(true);
        console.log('Connected to server');
    });
    
    socket.on('disconnect', () => {
        updateConnectionStatus(false);
        console.log('Disconnected from server');
    });
    
    socket.on('stats_update', (data) => {
        updateStatistics(data);
    });
    
    socket.on('packets_update', (packets) => {
        updatePacketTable(packets);
    });
    
    socket.on('suspicious_update', (activities) => {
        updateSuspiciousActivities(activities);
    });
    
    socket.on('error', (error) => {
        console.error('Socket error:', error);
    });
}

// Update connection status indicator
function updateConnectionStatus(connected) {
    const statusIndicator = document.querySelector('.status-indicator');
    const statusText = document.querySelector('.status-text');
    
    if (connected) {
        statusIndicator.classList.add('connected');
        statusText.textContent = 'Connected';
    } else {
        statusIndicator.classList.remove('connected');
        statusText.textContent = 'Disconnected';
    }
}

// Setup event listeners
function setupEventListeners() {
    document.getElementById('startBtn').addEventListener('click', startCapture);
    document.getElementById('stopBtn').addEventListener('click', stopCapture);
    document.getElementById('clearBtn').addEventListener('click', clearData);
}

// Start packet capture
async function startCapture() {
    try {
        const response = await fetch('/api/start', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json'
            },
            body: JSON.stringify({})
        });
        
        const data = await response.json();
        
        if (response.ok) {
            document.getElementById('startBtn').disabled = true;
            document.getElementById('stopBtn').disabled = false;
            document.getElementById('captureStatus').textContent = 'Capturing';
            document.getElementById('captureStatus').style.color = '#10b981';
            showNotification('Packet capture started', 'success');
        } else {
            showNotification(data.message || 'Failed to start capture', 'error');
        }
    } catch (error) {
        console.error('Error starting capture:', error);
        showNotification('Failed to start capture', 'error');
    }
}

// Stop packet capture
async function stopCapture() {
    try {
        const response = await fetch('/api/stop', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json'
            }
        });
        
        const data = await response.json();
        
        if (response.ok) {
            document.getElementById('startBtn').disabled = false;
            document.getElementById('stopBtn').disabled = true;
            document.getElementById('captureStatus').textContent = 'Stopped';
            document.getElementById('captureStatus').style.color = '#ef4444';
            showNotification('Packet capture stopped', 'success');
        } else {
            showNotification(data.message || 'Failed to stop capture', 'error');
        }
    } catch (error) {
        console.error('Error stopping capture:', error);
        showNotification('Failed to stop capture', 'error');
    }
}

// Clear all data
async function clearData() {
    if (!confirm('Are you sure you want to clear all captured data?')) {
        return;
    }
    
    try {
        const response = await fetch('/api/clear', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json'
            }
        });
        
        const data = await response.json();
        
        if (response.ok) {
            // Clear UI
            document.getElementById('totalPackets').textContent = '0';
            document.getElementById('totalBytes').textContent = '0 KB';
            document.getElementById('packetsPerSecond').textContent = '0';
            document.getElementById('captureDuration').textContent = '0s';
            
            // Clear tables
            document.getElementById('packetTableBody').innerHTML = '<tr class="no-data"><td colspan="7">No packets captured yet. Start capture to begin monitoring.</td></tr>';
            document.getElementById('dnsTableBody').innerHTML = '<tr class="no-data"><td colspan="3">No DNS queries detected.</td></tr>';
            document.getElementById('httpTableBody').innerHTML = '<tr class="no-data"><td colspan="5">No HTTP requests detected.</td></tr>';
            document.getElementById('alertsContainer').innerHTML = '<div class="no-alerts">No suspicious activities detected.</div>';
            
            // Reset charts
            if (protocolChart) {
                protocolChart.data.labels = [];
                protocolChart.data.datasets[0].data = [];
                protocolChart.update();
            }
            
            if (portsChart) {
                portsChart.data.labels = [];
                portsChart.data.datasets[0].data = [];
                portsChart.update();
            }
            
            showNotification('All data cleared', 'success');
        } else {
            showNotification(data.message || 'Failed to clear data', 'error');
        }
    } catch (error) {
        console.error('Error clearing data:', error);
        showNotification('Failed to clear data', 'error');
    }
}

// Update statistics display
function updateStatistics(stats) {
    document.getElementById('totalPackets').textContent = formatNumber(stats.total_packets);
    document.getElementById('totalBytes').textContent = formatBytes(stats.bytes_captured);
    document.getElementById('packetsPerSecond').textContent = stats.packets_per_second.toFixed(1);
    document.getElementById('captureDuration').textContent = formatDuration(stats.capture_duration);
    
    // Update charts
    updateProtocolChart(stats.protocols);
    updatePortsChart(stats.top_ports);
}

// Update packet table
function updatePacketTable(packets) {
    const tbody = document.getElementById('packetTableBody');
    const counter = document.getElementById('streamCounter');
    
    if (packets.length === 0) return;
    
    // Remove no-data message if exists
    const noData = tbody.querySelector('.no-data');
    if (noData) {
        tbody.innerHTML = '';
    }
    
    // Add new packets to top
    packets.reverse().forEach(packet => {
        const row = document.createElement('tr');
        row.innerHTML = `
            <td>${packet.number}</td>
            <td>${formatTime(packet.timestamp)}</td>
            <td><span class="protocol-badge protocol-${packet.protocol}">${packet.protocol}</span></td>
            <td>${packet.src || 'N/A'}</td>
            <td>${packet.dst || 'N/A'}</td>
            <td>${packet.length} bytes</td>
            <td>${escapeHtml(packet.info || '')}</td>
        `;
        tbody.insertBefore(row, tbody.firstChild);
    });
    
    // Limit rows
    while (tbody.children.length > 50) {
        tbody.removeChild(tbody.lastChild);
    }
    
    counter.textContent = `${tbody.children.length} packets`;
}

// Update protocol chart
function updateProtocolChart(protocols) {
    if (!protocolChart || !protocols) return;
    
    const labels = Object.keys(protocols);
    const data = Object.values(protocols);
    
    protocolChart.data.labels = labels;
    protocolChart.data.datasets[0].data = data;
    protocolChart.update();
}

// Update ports chart
function updatePortsChart(ports) {
    if (!portsChart || !ports) return;
    
    const labels = Object.keys(ports).map(port => `Port ${port}`);
    const data = Object.values(ports);
    
    portsChart.data.labels = labels;
    portsChart.data.datasets[0].data = data;
    portsChart.update();
}

// Update suspicious activities
function updateSuspiciousActivities(activities) {
    const container = document.getElementById('alertsContainer');
    const badge = document.getElementById('alertCount');
    
    if (activities.length === 0) return;
    
    // Remove no-alerts message if exists
    if (container.querySelector('.no-alerts')) {
        container.innerHTML = '';
    }
    
    activities.forEach(activity => {
        const alertDiv = document.createElement('div');
        alertDiv.className = `alert-item severity-${activity.severity}`;
        alertDiv.innerHTML = `
            <div class="alert-header">
                <span class="alert-type">${activity.type}</span>
                <span class="alert-severity ${activity.severity}">${activity.severity}</span>
            </div>
            <div class="alert-description">${escapeHtml(activity.description)}</div>
            <div class="alert-time">${formatTime(activity.timestamp)}</div>
        `;
        container.insertBefore(alertDiv, container.firstChild);
    });
    
    // Limit alerts
    while (container.children.length > 20) {
        container.removeChild(container.lastChild);
    }
    
    badge.textContent = `${container.children.length} alerts`;
}

// Initialize charts
function initializeCharts() {
    const protocolCtx = document.getElementById('protocolChart').getContext('2d');
    const portsCtx = document.getElementById('portsChart').getContext('2d');
    
    const chartOptions = {
        responsive: true,
        maintainAspectRatio: true,
        plugins: {
            legend: {
                display: true,
                position: 'bottom',
                labels: {
                    color: '#94a3b8',
                    padding: 15,
                    font: {
                        size: 12
                    }
                }
            }
        }
    };
    
    protocolChart = new Chart(protocolCtx, {
        type: 'doughnut',
        data: {
            labels: [],
            datasets: [{
                data: [],
                backgroundColor: [
                    '#2563eb',
                    '#10b981',
                    '#f59e0b',
                    '#8b5cf6',
                    '#ec4899',
                    '#06b6d4'
                ],
                borderWidth: 2,
                borderColor: '#1e293b'
            }]
        },
        options: chartOptions
    });
    
    portsChart = new Chart(portsCtx, {
        type: 'bar',
        data: {
            labels: [],
            datasets: [{
                label: 'Packets',
                data: [],
                backgroundColor: '#2563eb',
                borderColor: '#1d4ed8',
                borderWidth: 1
            }]
        },
        options: {
            ...chartOptions,
            scales: {
                y: {
                    beginAtZero: true,
                    ticks: {
                        color: '#94a3b8'
                    },
                    grid: {
                        color: '#334155'
                    }
                },
                x: {
                    ticks: {
                        color: '#94a3b8'
                    },
                    grid: {
                        color: '#334155'
                    }
                }
            }
        }
    });
}

// Load initial data
async function loadInitialData() {
    try {
        // Load statistics
        const statsResponse = await fetch('/api/stats');
        const stats = await statsResponse.json();
        updateStatistics(stats);
        
        // Load recent packets
        const packetsResponse = await fetch('/api/packets?limit=20');
        const packets = await packetsResponse.json();
        if (packets.length > 0) {
            updatePacketTable(packets);
        }
        
        // Load DNS queries
        const dnsResponse = await fetch('/api/dns?limit=20');
        const dnsQueries = await dnsResponse.json();
        updateDNSTable(dnsQueries);
        
        // Load HTTP requests
        const httpResponse = await fetch('/api/http?limit=20');
        const httpRequests = await httpResponse.json();
        updateHTTPTable(httpRequests);
        
        // Load suspicious activities
        const suspiciousResponse = await fetch('/api/suspicious?limit=20');
        const suspicious = await suspiciousResponse.json();
        if (suspicious.length > 0) {
            updateSuspiciousActivities(suspicious);
        }
        
    } catch (error) {
        console.error('Error loading initial data:', error);
    }
}

// Update DNS table
function updateDNSTable(queries) {
    const tbody = document.getElementById('dnsTableBody');
    const counter = document.getElementById('dnsCounter');
    
    if (queries.length === 0) return;
    
    tbody.innerHTML = '';
    
    queries.forEach(query => {
        const row = document.createElement('tr');
        row.innerHTML = `
            <td>${formatTime(query.timestamp)}</td>
            <td>${query.src}</td>
            <td>${escapeHtml(query.query)}</td>
        `;
        tbody.appendChild(row);
    });
    
    counter.textContent = `${queries.length} queries`;
}

// Update HTTP table
function updateHTTPTable(requests) {
    const tbody = document.getElementById('httpTableBody');
    const counter = document.getElementById('httpCounter');
    
    if (requests.length === 0) return;
    
    tbody.innerHTML = '';
    
    requests.forEach(req => {
        const row = document.createElement('tr');
        row.innerHTML = `
            <td>${formatTime(req.timestamp)}</td>
            <td><strong>${req.method}</strong></td>
            <td>${escapeHtml(req.host)}</td>
            <td>${escapeHtml(req.path)}</td>
            <td>${req.src}</td>
        `;
        tbody.appendChild(row);
    });
    
    counter.textContent = `${requests.length} requests`;
}

// Utility functions
function formatNumber(num) {
    return num.toLocaleString();
}

function formatBytes(bytes) {
    if (bytes === 0) return '0 KB';
    const k = 1024;
    const sizes = ['Bytes', 'KB', 'MB', 'GB'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
}

function formatDuration(seconds) {
    if (seconds < 60) {
        return `${Math.floor(seconds)}s`;
    } else if (seconds < 3600) {
        const mins = Math.floor(seconds / 60);
        const secs = Math.floor(seconds % 60);
        return `${mins}m ${secs}s`;
    } else {
        const hours = Math.floor(seconds / 3600);
        const mins = Math.floor((seconds % 3600) / 60);
        return `${hours}h ${mins}m`;
    }
}

function formatTime(timestamp) {
    const date = new Date(timestamp);
    return date.toLocaleTimeString();
}

function escapeHtml(text) {
    const div = document.createElement('div');
    div.textContent = text;
    return div.innerHTML;
}

function showNotification(message, type) {
    console.log(`[${type.toUpperCase()}] ${message}`);
}
