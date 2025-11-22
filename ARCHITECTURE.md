# NetPulse - Technical Architecture Document

## System Overview

NetPulse is a professional-grade network traffic analyzer built with a modern full-stack architecture. The system captures and analyzes network packets in real-time, providing immediate insights into network behavior, protocol usage, and potential security threats.

## Architecture Layers

### 1. Network Capture Layer (Scapy)
**Purpose**: Raw packet capture and low-level network access

**Components**:
- Scapy library for packet sniffing
- BPF (Berkeley Packet Filter) support
- Multi-protocol packet parsing

**Key Functions**:
- Interface with network adapters
- Filter packets based on BPF expressions
- Parse packet headers and payloads
- Extract protocol-specific information

### 2. Analysis Engine (packet_sniffer.py)
**Purpose**: Process and analyze captured packets

**Components**:
- PacketAnalyzer class (main engine)
- Protocol identification system
- Threat detection algorithms
- Statistical aggregation

**Data Structures**:
- Circular buffers (deque) for memory efficiency
- Hash tables (defaultdict) for fast lookups
- Thread-safe data access

**Processing Pipeline**:
```
Raw Packet → IP Layer Analysis → Protocol Detection → 
Threat Analysis → Statistical Update → Storage
```

### 3. Application Server (app.py)
**Purpose**: REST API and WebSocket server

**Components**:
- Flask web framework
- Flask-SocketIO for WebSocket support
- CORS configuration for cross-origin requests
- Background thread for real-time broadcasts

**API Design**:
- RESTful endpoints for control operations
- WebSocket channels for real-time data streaming
- JSON response format
- Error handling and validation

### 4. Frontend Layer (HTML/CSS/JS)
**Purpose**: User interface and data visualization

**Components**:
- Responsive HTML5 dashboard
- CSS3 with custom styling and animations
- JavaScript ES6+ for interactivity
- Chart.js for data visualization
- Socket.IO client for WebSocket communication

## Data Flow Architecture

### Capture Flow
```
Network Interface → Scapy → PacketAnalyzer → 
In-Memory Storage → API Endpoints → WebSocket Broadcast → 
Frontend Updates
```

### Request Flow
```
User Action → Frontend JavaScript → HTTP Request → 
Flask Route Handler → PacketAnalyzer Method → 
JSON Response → Frontend Update
```

## Threading Model

### Main Thread
- Flask application server
- HTTP request handling
- WebSocket connection management

### Capture Thread
- Spawned when capture starts
- Runs Scapy sniff() in background
- Processes packets asynchronously
- Stops on capture_active flag

### Broadcast Thread
- Spawned when capture starts
- Sends periodic updates to clients
- Runs every 1 second
- Manages WebSocket emissions

## Protocol Detection System

### Supported Protocols
1. **TCP**: Connection-oriented traffic
2. **UDP**: Connectionless traffic
3. **DNS**: Domain name queries
4. **HTTP**: Unencrypted web traffic
5. **TLS/SSL**: Encrypted traffic (port 443)

### Detection Logic
```python
if IP in packet:
    if TCP in packet:
        protocol = "TCP"
        if port == 443:
            protocol = "TLS"
        if HTTPRequest in packet:
            protocol = "HTTP"
    elif UDP in packet:
        protocol = "UDP"
        if DNS in packet:
            protocol = "DNS"
```

## Threat Detection System

### Detection Categories

**1. Port Scanning**
- Tracks unique ports accessed per IP
- Threshold: 10 different ports
- Severity: HIGH

**2. Connection Flooding**
- Monitors connection rate per IP
- Threshold: 100 connections
- Severity: MEDIUM

**3. Sensitive Port Access**
- Detects access to common attack vectors
- Ports: 21 (FTP), 22 (SSH), 23 (Telnet), 135 (RPC), 3389 (RDP)
- Severity: MEDIUM

### Alert System
```python
suspicious_activities = {
    'timestamp': ISO8601,
    'type': 'Port Scan' | 'High Connection Rate' | 'Sensitive Port Access',
    'src_ip': string,
    'severity': 'HIGH' | 'MEDIUM' | 'LOW',
    'description': string
}
```

## Memory Management

### Data Structures with Limits
- `packets`: deque with maxlen=1000
- `dns_queries`: deque with maxlen=100
- `http_requests`: deque with maxlen=100
- `suspicious_activities`: deque with maxlen=50

### Benefits
- Automatic memory cleanup
- Constant memory footprint
- O(1) append and pop operations
- Thread-safe operations

## Real-time Communication

### WebSocket Events

**Server → Client**:
- `connection_response`: Connection acknowledgment
- `stats_update`: Statistics every second
- `packets_update`: Recent packets batch
- `suspicious_update`: Security alerts
- `error`: Error messages

**Client → Server**:
- `connect`: Initial connection
- `disconnect`: Connection closed
- `request_update`: Manual refresh

### Update Frequency
- Statistics: 1 second intervals
- Packets: 1 second intervals (batches of 10)
- Alerts: Immediate on detection

## Security Considerations

### Privilege Requirements
- Administrator/root access required
- Raw socket access needed
- Network interface control

### Data Handling
- In-memory only (no disk writes)
- Data cleared on application stop
- No packet payload storage for privacy

### Network Safety
- Read-only packet capture
- No packet injection
- No network modification
- Monitoring mode only

## Performance Optimizations

### Packet Processing
- Efficient data structures (deque, defaultdict)
- Minimal packet storage
- Background thread processing
- Non-blocking I/O

### Frontend
- Batched updates (not per packet)
- Chart update throttling
- DOM manipulation optimization
- Limited table row count

### Memory
- Circular buffers prevent overflow
- Automatic old data eviction
- Efficient JSON serialization

## Scalability Considerations

### Current Limitations
- Single-threaded packet processing
- In-memory storage only
- Single capture interface
- No distributed capture

### Potential Enhancements
- Multi-threaded packet processing
- Database backend for history
- Multiple interface support
- Capture node clustering
- Advanced ML-based threat detection

## Technology Justifications

### Why Scapy?
- Python-native packet manipulation
- Extensive protocol support
- Active development and community
- Cross-platform compatibility

### Why Flask?
- Lightweight and flexible
- Easy WebSocket integration
- Rapid development
- Excellent documentation

### Why WebSockets?
- True real-time bidirectional communication
- Lower latency than polling
- Efficient for continuous updates
- Browser-native support

### Why Chart.js?
- Simple API
- Responsive charts
- Good performance
- Attractive visualizations

## Error Handling

### Capture Errors
- Interface not available
- Permission denied
- Packet processing failures

### API Errors
- Invalid requests (400)
- Server errors (500)
- Capture conflicts

### Frontend Errors
- WebSocket disconnections
- Failed API requests
- Chart rendering issues

## Testing Strategies

### Unit Testing
- Packet processing logic
- Protocol detection
- Threat detection algorithms

### Integration Testing
- API endpoints
- WebSocket communication
- End-to-end packet flow

### Performance Testing
- High packet rate handling
- Memory usage under load
- Concurrent client connections

## Deployment Considerations

### Development
- Debug mode enabled
- Local host binding
- Verbose logging

### Production
- Debug mode disabled
- Proper host binding
- SSL/TLS for WebSocket
- Access control
- Rate limiting
- Logging and monitoring

## Code Quality

### Design Patterns
- Singleton (PacketAnalyzer instance)
- Observer (WebSocket updates)
- Factory (Packet processing)

### Best Practices
- Type hints where applicable
- Comprehensive error handling
- Modular code structure
- Clear separation of concerns

## Future Enhancements

### Planned Features
- Packet filtering UI
- Export captured data
- Historical analysis
- Advanced visualizations
- Custom alert rules
- Integration with SIEM systems
- Machine learning anomaly detection

### Technical Improvements
- Async/await for I/O operations
- Redis for distributed caching
- PostgreSQL for persistent storage
- Kubernetes deployment
- Docker containerization

## Conclusion

NetPulse demonstrates a complete understanding of:
- Low-level network programming
- Real-time system architecture
- Full-stack web development
- Security analysis principles
- Performance optimization
- Professional software design

The architecture is designed for clarity, maintainability, and extensibility while providing production-ready functionality for network traffic analysis and security monitoring.
