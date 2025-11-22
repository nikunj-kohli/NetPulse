"""
NetPulse - Live Network Traffic Analyzer
Flask backend with REST API and WebSocket support
"""

from flask import Flask, render_template, jsonify, request
from flask_socketio import SocketIO, emit
from flask_cors import CORS
import threading
import time
from packet_sniffer import PacketAnalyzer

app = Flask(__name__)
app.config['SECRET_KEY'] = 'netpulse-secret-key-2025'
CORS(app)
socketio = SocketIO(app, cors_allowed_origins="*", async_mode='threading')

# Global packet analyzer instance
analyzer = PacketAnalyzer()

# Background thread for broadcasting updates
broadcast_thread = None
broadcast_active = False

def broadcast_updates():
    """Background thread to broadcast real-time updates to clients"""
    global broadcast_active
    while broadcast_active:
        try:
            if analyzer.capture_active:
                # Send statistics update
                stats = analyzer.get_statistics()
                socketio.emit('stats_update', stats, namespace='/')
                
                # Send recent packets
                recent_packets = analyzer.get_recent_packets(limit=10)
                socketio.emit('packets_update', recent_packets, namespace='/')
                
                # Send suspicious activities
                suspicious = analyzer.get_suspicious_activities(limit=5)
                if suspicious:
                    socketio.emit('suspicious_update', suspicious, namespace='/')
                
            time.sleep(1)  # Update every second
        except Exception as e:
            print(f"Broadcast error: {e}")
            time.sleep(1)

@app.route('/')
def index():
    """Serve main dashboard"""
    return render_template('index.html')

@app.route('/api/start', methods=['POST'])
def start_capture():
    """Start packet capture"""
    try:
        data = request.get_json() or {}
        interface = data.get('interface')
        filter_str = data.get('filter')
        
        success = analyzer.start_capture(interface=interface, filter_str=filter_str)
        
        if success:
            # Start broadcast thread
            global broadcast_thread, broadcast_active
            if not broadcast_active:
                broadcast_active = True
                broadcast_thread = threading.Thread(target=broadcast_updates, daemon=True)
                broadcast_thread.start()
            
            return jsonify({
                'status': 'success',
                'message': 'Packet capture started'
            })
        else:
            return jsonify({
                'status': 'error',
                'message': 'Capture already running'
            }), 400
            
    except Exception as e:
        return jsonify({
            'status': 'error',
            'message': str(e)
        }), 500

@app.route('/api/stop', methods=['POST'])
def stop_capture():
    """Stop packet capture"""
    try:
        analyzer.stop_capture()
        
        global broadcast_active
        broadcast_active = False
        
        return jsonify({
            'status': 'success',
            'message': 'Packet capture stopped'
        })
    except Exception as e:
        return jsonify({
            'status': 'error',
            'message': str(e)
        }), 500

@app.route('/api/stats', methods=['GET'])
def get_stats():
    """Get current statistics"""
    try:
        stats = analyzer.get_statistics()
        return jsonify(stats)
    except Exception as e:
        return jsonify({
            'status': 'error',
            'message': str(e)
        }), 500

@app.route('/api/packets', methods=['GET'])
def get_packets():
    """Get recent packets"""
    try:
        limit = request.args.get('limit', 50, type=int)
        packets = analyzer.get_recent_packets(limit=limit)
        return jsonify(packets)
    except Exception as e:
        return jsonify({
            'status': 'error',
            'message': str(e)
        }), 500

@app.route('/api/dns', methods=['GET'])
def get_dns():
    """Get DNS queries"""
    try:
        limit = request.args.get('limit', 20, type=int)
        dns_queries = analyzer.get_dns_queries(limit=limit)
        return jsonify(dns_queries)
    except Exception as e:
        return jsonify({
            'status': 'error',
            'message': str(e)
        }), 500

@app.route('/api/http', methods=['GET'])
def get_http():
    """Get HTTP requests"""
    try:
        limit = request.args.get('limit', 20, type=int)
        http_requests = analyzer.get_http_requests(limit=limit)
        return jsonify(http_requests)
    except Exception as e:
        return jsonify({
            'status': 'error',
            'message': str(e)
        }), 500

@app.route('/api/suspicious', methods=['GET'])
def get_suspicious():
    """Get suspicious activities"""
    try:
        limit = request.args.get('limit', 20, type=int)
        suspicious = analyzer.get_suspicious_activities(limit=limit)
        return jsonify(suspicious)
    except Exception as e:
        return jsonify({
            'status': 'error',
            'message': str(e)
        }), 500

@app.route('/api/clear', methods=['POST'])
def clear_data():
    """Clear all captured data"""
    try:
        analyzer.clear_data()
        return jsonify({
            'status': 'success',
            'message': 'Data cleared'
        })
    except Exception as e:
        return jsonify({
            'status': 'error',
            'message': str(e)
        }), 500

@socketio.on('connect')
def handle_connect():
    """Handle client connection"""
    print('Client connected')
    emit('connection_response', {'status': 'connected'})

@socketio.on('disconnect')
def handle_disconnect():
    """Handle client disconnection"""
    print('Client disconnected')

@socketio.on('request_update')
def handle_update_request():
    """Handle manual update request from client"""
    try:
        stats = analyzer.get_statistics()
        emit('stats_update', stats)
    except Exception as e:
        emit('error', {'message': str(e)})

if __name__ == '__main__':
    print("=" * 60)
    print("NetPulse - Live Network Traffic Analyzer")
    print("=" * 60)
    print("Starting server on http://localhost:5000")
    print("Note: Administrator/root privileges may be required for packet capture")
    print("=" * 60)
    
    socketio.run(app, debug=True, host='0.0.0.0', port=5000, allow_unsafe_werkzeug=True)
