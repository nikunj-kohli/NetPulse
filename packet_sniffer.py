"""
NetPulse - Live Network Traffic Analyzer
Core packet capture and analysis engine
"""

import threading
import time
from datetime import datetime
from collections import defaultdict, deque
from scapy.all import sniff, IP, TCP, UDP, DNS, DNSQR, DNSRR, Raw
from scapy.layers.http import HTTPRequest, HTTPResponse
import socket

class PacketAnalyzer:
    def __init__(self, max_packets=1000):
        self.packets = deque(maxlen=max_packets)
        self.protocol_stats = defaultdict(int)
        self.ip_stats = defaultdict(int)
        self.port_stats = defaultdict(int)
        self.dns_queries = deque(maxlen=100)
        self.http_requests = deque(maxlen=100)
        self.suspicious_activities = deque(maxlen=50)
        self.capture_active = False
        self.capture_thread = None
        self.packet_count = 0
        self.start_time = None
        self.bytes_captured = 0
        
        # Threat detection thresholds
        self.port_scan_threshold = 10
        self.port_access_tracker = defaultdict(lambda: defaultdict(int))
        self.connection_tracker = defaultdict(int)
        
    def start_capture(self, interface=None, filter_str=None):
        """Start packet capture in background thread"""
        if self.capture_active:
            return False
        
        self.capture_active = True
        self.start_time = datetime.now()
        self.capture_thread = threading.Thread(
            target=self._capture_packets,
            args=(interface, filter_str),
            daemon=True
        )
        self.capture_thread.start()
        return True
    
    def stop_capture(self):
        """Stop packet capture"""
        self.capture_active = False
        if self.capture_thread:
            self.capture_thread.join(timeout=2)
        
    def _capture_packets(self, interface, filter_str):
        """Background packet capture worker"""
        try:
            sniff(
                iface=interface,
                prn=self._process_packet,
                store=False,
                stop_filter=lambda x: not self.capture_active,
                filter=filter_str
            )
        except Exception as e:
            print(f"Capture error: {e}")
            self.capture_active = False
    
    def _process_packet(self, packet):
        """Process individual packet and extract information"""
        try:
            self.packet_count += 1
            self.bytes_captured += len(packet)
            
            packet_info = {
                'timestamp': datetime.now().isoformat(),
                'number': self.packet_count,
                'length': len(packet),
                'protocol': 'OTHER',
                'src': None,
                'dst': None,
                'src_port': None,
                'dst_port': None,
                'info': ''
            }
            
            # IP layer analysis
            if IP in packet:
                packet_info['src'] = packet[IP].src
                packet_info['dst'] = packet[IP].dst
                self.ip_stats[packet[IP].src] += 1
                self.ip_stats[packet[IP].dst] += 1
                
                # Protocol identification
                if TCP in packet:
                    packet_info['protocol'] = 'TCP'
                    packet_info['src_port'] = packet[TCP].sport
                    packet_info['dst_port'] = packet[TCP].dport
                    self.port_stats[packet[TCP].dport] += 1
                    self._detect_port_scan(packet[IP].src, packet[TCP].dport)
                    
                elif UDP in packet:
                    packet_info['protocol'] = 'UDP'
                    packet_info['src_port'] = packet[UDP].sport
                    packet_info['dst_port'] = packet[UDP].dport
                    self.port_stats[packet[UDP].dport] += 1
                
                # Update protocol statistics
                self.protocol_stats[packet_info['protocol']] += 1
                
                # DNS analysis
                if DNS in packet and packet.haslayer(DNSQR):
                    query = packet[DNSQR].qname.decode('utf-8', errors='ignore')
                    packet_info['protocol'] = 'DNS'
                    packet_info['info'] = f"Query: {query}"
                    self.dns_queries.append({
                        'timestamp': packet_info['timestamp'],
                        'query': query,
                        'src': packet_info['src']
                    })
                
                # HTTP analysis
                if packet.haslayer(HTTPRequest):
                    http_layer = packet[HTTPRequest]
                    method = http_layer.Method.decode('utf-8', errors='ignore')
                    host = http_layer.Host.decode('utf-8', errors='ignore') if http_layer.Host else 'Unknown'
                    path = http_layer.Path.decode('utf-8', errors='ignore') if http_layer.Path else '/'
                    
                    packet_info['protocol'] = 'HTTP'
                    packet_info['info'] = f"{method} {host}{path}"
                    
                    self.http_requests.append({
                        'timestamp': packet_info['timestamp'],
                        'method': method,
                        'host': host,
                        'path': path,
                        'src': packet_info['src']
                    })
                
                # TLS/SSL detection
                if TCP in packet and packet[TCP].dport == 443:
                    packet_info['protocol'] = 'TLS'
                    packet_info['info'] = 'Encrypted traffic'
                
                # Detect suspicious patterns
                self._detect_suspicious_activity(packet, packet_info)
            
            # Store packet information
            self.packets.append(packet_info)
            
        except Exception as e:
            print(f"Packet processing error: {e}")
    
    def _detect_port_scan(self, src_ip, dst_port):
        """Detect potential port scanning activity"""
        self.port_access_tracker[src_ip][dst_port] += 1
        
        # Check if source IP is accessing too many different ports
        unique_ports = len(self.port_access_tracker[src_ip])
        if unique_ports > self.port_scan_threshold:
            self.suspicious_activities.append({
                'timestamp': datetime.now().isoformat(),
                'type': 'Port Scan',
                'src_ip': src_ip,
                'severity': 'HIGH',
                'description': f'Possible port scan detected from {src_ip} - {unique_ports} ports accessed'
            })
    
    def _detect_suspicious_activity(self, packet, packet_info):
        """Detect various suspicious network patterns"""
        try:
            # High connection rate from single IP
            if packet_info['src']:
                self.connection_tracker[packet_info['src']] += 1
                
                # Check for flooding
                if self.connection_tracker[packet_info['src']] > 100:
                    self.suspicious_activities.append({
                        'timestamp': datetime.now().isoformat(),
                        'type': 'High Connection Rate',
                        'src_ip': packet_info['src'],
                        'severity': 'MEDIUM',
                        'description': f'Unusually high connection rate from {packet_info["src"]}'
                    })
                    self.connection_tracker[packet_info['src']] = 0  # Reset counter
            
            # Detect common attack ports
            attack_ports = {23: 'Telnet', 3389: 'RDP', 22: 'SSH', 21: 'FTP', 135: 'RPC'}
            if packet_info['dst_port'] in attack_ports:
                self.suspicious_activities.append({
                    'timestamp': datetime.now().isoformat(),
                    'type': 'Sensitive Port Access',
                    'src_ip': packet_info['src'],
                    'dst_port': packet_info['dst_port'],
                    'severity': 'MEDIUM',
                    'description': f'Access attempt to {attack_ports[packet_info["dst_port"]]} port {packet_info["dst_port"]}'
                })
            
        except Exception as e:
            print(f"Suspicious activity detection error: {e}")
    
    def get_statistics(self):
        """Get comprehensive network statistics"""
        elapsed_time = (datetime.now() - self.start_time).total_seconds() if self.start_time else 0
        
        return {
            'total_packets': self.packet_count,
            'bytes_captured': self.bytes_captured,
            'capture_duration': elapsed_time,
            'packets_per_second': round(self.packet_count / elapsed_time, 2) if elapsed_time > 0 else 0,
            'protocols': dict(self.protocol_stats),
            'top_ips': dict(sorted(self.ip_stats.items(), key=lambda x: x[1], reverse=True)[:10]),
            'top_ports': dict(sorted(self.port_stats.items(), key=lambda x: x[1], reverse=True)[:10]),
            'is_capturing': self.capture_active
        }
    
    def get_recent_packets(self, limit=50):
        """Get most recent packets"""
        return list(self.packets)[-limit:]
    
    def get_dns_queries(self, limit=20):
        """Get recent DNS queries"""
        return list(self.dns_queries)[-limit:]
    
    def get_http_requests(self, limit=20):
        """Get recent HTTP requests"""
        return list(self.http_requests)[-limit:]
    
    def get_suspicious_activities(self, limit=20):
        """Get recent suspicious activities"""
        return list(self.suspicious_activities)[-limit:]
    
    def clear_data(self):
        """Clear all captured data"""
        self.packets.clear()
        self.protocol_stats.clear()
        self.ip_stats.clear()
        self.port_stats.clear()
        self.dns_queries.clear()
        self.http_requests.clear()
        self.suspicious_activities.clear()
        self.packet_count = 0
        self.bytes_captured = 0
        self.port_access_tracker.clear()
        self.connection_tracker.clear()
