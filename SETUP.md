# NetPulse Installation and Setup Guide

## Quick Start Guide

### Step 1: Install Npcap (Windows Only)
1. Download Npcap from: https://npcap.com/
2. Run the installer as Administrator
3. During installation, check "Install Npcap in WinPcap API-compatible Mode"
4. Restart your computer if prompted

### Step 2: Install Python Dependencies
Open PowerShell as Administrator and navigate to the NetPulse directory:
```powershell
cd E:\project\NetPulse
pip install -r requirements.txt
```

### Step 3: Run the Application
```powershell
python app.py
```

### Step 4: Access the Dashboard
Open your browser and go to: http://localhost:5000

## Testing the Application

Once the dashboard loads:
1. Click "Start Capture" button
2. Open another browser tab and visit some websites
3. Watch the packets appear in real-time on the dashboard
4. Check the DNS queries section for domain lookups
5. Monitor the protocol distribution chart
6. Review any suspicious activities detected

## Expected Behavior

When working correctly, you should see:
- Connection status showing "Connected" in green
- Packet count increasing when you browse websites
- Protocol distribution chart updating
- Live packet stream showing TCP, UDP, DNS, HTTP traffic
- DNS queries appearing as you visit websites
- Top ports chart showing commonly used ports (80, 443, 53, etc.)

## Common Ports You Will See

- Port 80: HTTP web traffic
- Port 443: HTTPS secure web traffic
- Port 53: DNS queries
- Port 22: SSH connections
- Port 3389: Remote Desktop (if active)

## Troubleshooting

### If no packets are captured:
1. Make sure you ran PowerShell as Administrator
2. Verify Npcap is installed correctly
3. Check Windows Firewall settings
4. Try generating traffic (browse websites, ping servers)

### If you see "Module not found" errors:
```powershell
pip install flask flask-socketio flask-cors scapy python-socketio eventlet
```

### If port 5000 is already in use:
Edit app.py and change the port number in the last line:
```python
socketio.run(app, debug=True, host='0.0.0.0', port=5001)
```

## Demo Tips for Presentation

1. Start capture before demo begins
2. Open multiple websites to generate varied traffic
3. Point out the real-time nature of the dashboard
4. Highlight the threat detection system
5. Show the protocol breakdown chart
6. Demonstrate the clear data functionality
7. Explain the technical architecture

## Advanced Usage

### Capture Only HTTP Traffic
Modify the start capture request to include a filter:
```javascript
// In app.js, modify startCapture function
body: JSON.stringify({
    filter: "tcp port 80"
})
```

### Monitor Specific Interface
If you have multiple network interfaces:
```javascript
body: JSON.stringify({
    interface: "eth0"  // or "Wi-Fi" on Windows
})
```

## Performance Notes

- The application stores the last 1000 packets in memory
- Statistics are updated every second
- Charts refresh automatically with new data
- Memory usage is optimized with deque data structures

## Security Reminder

Always run this on your own network or with explicit permission. Network packet capture requires administrator privileges and should only be used for legitimate monitoring purposes.
