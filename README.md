# NetPulse - Live Network Traffic Analyzer

A professional real-time network packet analyzer with protocol identification, threat detection, and live visualization dashboard.

## Features

### Core Capabilities
- **Live Packet Capture**: Real-time network traffic monitoring using Scapy
- **Protocol Analysis**: Automatic identification of TCP, UDP, DNS, HTTP, TLS/SSL protocols
- **Traffic Statistics**: Comprehensive metrics including packet count, data volume, and capture rates
- **Real-time Dashboard**: Professional web interface with live updates via WebSockets

### Advanced Features
- **Threat Detection**: Automated detection of suspicious activities including:
  - Port scanning attempts
  - High connection rate anomalies
  - Sensitive port access attempts
  - Unusual traffic patterns
- **DNS Query Monitoring**: Track and log all DNS resolution requests
- **HTTP Traffic Analysis**: Capture and display HTTP method calls, hosts, and paths
- **Visual Analytics**: Interactive charts for protocol distribution and port usage
- **IP Address Tracking**: Monitor top source and destination addresses

### Technical Highlights
- Low-level packet processing with Scapy
- Multi-threaded architecture for concurrent capture and analysis
- WebSocket-based real-time communication
- RESTful API for programmatic access
- Responsive modern UI with dark theme
- Configurable capture filters and thresholds

## Technology Stack

- **Backend**: Python 3.8+, Flask, Flask-SocketIO
- **Packet Processing**: Scapy (low-level network packet manipulation)
- **Frontend**: HTML5, CSS3, JavaScript (ES6+)
- **Real-time Communication**: WebSockets via Socket.IO
- **Data Visualization**: Chart.js for interactive graphs
- **Threading**: Python threading for concurrent operations

## Installation

### Prerequisites
- Python 3.8 or higher
- Administrator/root privileges (required for packet capture)
- Npcap (Windows) or libpcap (Linux/macOS)

### Windows Setup
1. Install Npcap from https://npcap.com/ (required for packet capture on Windows)
   - During installation, enable "WinPcap API-compatible Mode"

2. Clone or download this repository

3. Install Python dependencies:
```bash
pip install -r requirements.txt
```

### Linux/macOS Setup
1. Install libpcap:
```bash
# Ubuntu/Debian
sudo apt-get install libpcap-dev

# macOS
brew install libpcap
```

2. Install Python dependencies:
```bash
pip install -r requirements.txt
```

## Usage

### Starting the Application

Run with administrator privileges:

**Windows (PowerShell as Administrator):**
```powershell
python app.py
```

**Linux/macOS:**
```bash
sudo python3 app.py
```

### Accessing the Dashboard

1. Open your web browser
2. Navigate to: `http://localhost:5000`
3. Click "Start Capture" to begin monitoring network traffic

### Basic Operations

**Start Capture**: Click the "Start Capture" button to begin packet analysis
**Stop Capture**: Click the "Stop Capture" button to pause monitoring
**Clear Data**: Remove all captured data and reset statistics

### Understanding the Dashboard

**Statistics Cards**: Display total packets, data volume, capture rate, and duration
**Protocol Distribution**: Pie chart showing traffic breakdown by protocol
**Top Ports**: Bar chart displaying most frequently accessed ports
**Live Packet Stream**: Real-time table of captured packets with full details
**DNS Queries**: List of domain name resolution requests
**HTTP Requests**: Captured HTTP traffic with methods and URLs
**Suspicious Activities**: Security alerts for detected anomalies

## API Reference

### REST Endpoints

**POST /api/start**
- Start packet capture
- Optional JSON body: `{"interface": "eth0", "filter": "tcp port 80"}`

**POST /api/stop**
- Stop packet capture

**GET /api/stats**
- Retrieve current statistics

**GET /api/packets**
- Get recent packets
- Query param: `limit` (default: 50)

**GET /api/dns**
- Get DNS queries
- Query param: `limit` (default: 20)

**GET /api/http**
- Get HTTP requests
- Query param: `limit` (default: 20)

**GET /api/suspicious**
- Get suspicious activities
- Query param: `limit` (default: 20)

**POST /api/clear**
- Clear all captured data

### WebSocket Events

**Connection**: Automatic on page load
**stats_update**: Broadcast every second during capture
**packets_update**: Real-time packet stream
**suspicious_update**: Immediate alerts for threats

## Security Considerations

### Required Permissions
- Administrator/root access is mandatory for raw packet capture
- The application requires elevated privileges to access network interfaces

### Data Privacy
- All captured data is stored in memory only
- No persistent storage of network traffic
- Data is cleared when application stops or on manual clear

### Network Safety
- Packet capture is read-only (monitoring mode)
- No packets are injected or modified
- No active network scanning performed

### Best Practices
- Use only on networks you own or have permission to monitor
- Be aware of legal requirements in your jurisdiction
- Secure the web interface if exposed beyond localhost
- Consider firewall rules to restrict access

## Architecture

### System Components

**packet_sniffer.py**: Core engine for packet capture and analysis
- Multi-threaded packet processing
- Protocol identification logic
- Threat detection algorithms
- Statistical data aggregation

**app.py**: Flask web server and API
- RESTful API endpoints
- WebSocket communication handler
- Background thread for real-time broadcasts
- Request routing and error handling

**Frontend (HTML/CSS/JS)**: Interactive dashboard
- Real-time data visualization
- Chart.js integration for graphs
- WebSocket client for live updates
- Responsive layout for all devices

### Data Flow

1. Scapy captures raw network packets
2. PacketAnalyzer processes and classifies each packet
3. Flask API exposes data through REST endpoints
4. WebSocket broadcasts updates to connected clients
5. Frontend updates UI in real-time with received data

## Performance Tuning

### Capture Optimization
- Use BPF filters to reduce packet volume: `filter="tcp port 80"`
- Adjust `max_packets` in PacketAnalyzer for memory management
- Limit stored packets with deque maxlen parameters

### Detection Thresholds
- Modify `port_scan_threshold` for port scan sensitivity
- Adjust connection tracking limits in threat detection
- Configure alert retention in suspicious activity deque

## Troubleshooting

### Common Issues

**"Permission denied" error**
- Solution: Run with administrator/root privileges

**"No module named 'scapy'" error**
- Solution: Install requirements with `pip install -r requirements.txt`

**No packets being captured**
- Check if Npcap/libpcap is properly installed
- Verify network interface is active
- Try running without capture filters first

**WebSocket connection fails**
- Check if port 5000 is available
- Verify firewall settings
- Ensure Flask-SocketIO is properly installed

**High memory usage**
- Reduce `max_packets` in PacketAnalyzer
- Clear data more frequently
- Use stricter capture filters

## Development

### Project Structure
```
NetPulse/
├── app.py                 # Flask application and API
├── packet_sniffer.py      # Core packet capture engine
├── requirements.txt       # Python dependencies
├── README.md             # Documentation
├── templates/
│   └── index.html        # Dashboard HTML
└── static/
    ├── css/
    │   └── style.css     # Dashboard styles
    └── js/
        └── app.js        # Frontend JavaScript
```

### Extending Functionality

**Adding New Protocol Detection:**
- Modify `_process_packet()` in packet_sniffer.py
- Add protocol classification logic
- Update frontend protocol badges in CSS

**Custom Threat Detection:**
- Implement new detection methods in PacketAnalyzer
- Add to `_detect_suspicious_activity()`
- Define severity levels and thresholds

**Additional Visualizations:**
- Create new Chart.js instances in app.js
- Add corresponding HTML containers
- Implement data update functions

## License

This project is provided as-is for educational and professional demonstration purposes.

## Disclaimer

This tool is intended for network monitoring and security analysis on networks where you have explicit permission. Unauthorized network monitoring may be illegal in your jurisdiction. Users are responsible for ensuring compliance with applicable laws and regulations.

## Author

Developed as a professional cybersecurity portfolio project demonstrating:
- Low-level network programming
- Real-time data processing
- Full-stack web development
- Security analysis and threat detection
- Modern UI/UX design principles

## Support

For issues, questions, or contributions, please review the code structure and documentation. This is a demonstration project showcasing technical capabilities in network security and real-time systems programming.
