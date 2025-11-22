"""
NetPulse Configuration
Centralized configuration management for the application
"""

import os

class Config:
    """Base configuration"""
    
    # Flask Configuration
    SECRET_KEY = os.environ.get('SECRET_KEY') or 'netpulse-secret-key-2025'
    DEBUG = False
    HOST = '0.0.0.0'
    PORT = 5000
    
    # Packet Capture Configuration
    MAX_PACKETS_STORED = 1000
    MAX_DNS_QUERIES = 100
    MAX_HTTP_REQUESTS = 100
    MAX_SUSPICIOUS_ACTIVITIES = 50
    
    # Threat Detection Thresholds
    PORT_SCAN_THRESHOLD = 10  # Number of unique ports before flagging
    CONNECTION_RATE_THRESHOLD = 100  # Connections per IP before flagging
    
    # Sensitive Ports to Monitor
    SENSITIVE_PORTS = {
        21: 'FTP',
        22: 'SSH',
        23: 'Telnet',
        135: 'RPC',
        3389: 'RDP',
        445: 'SMB',
        1433: 'MSSQL',
        3306: 'MySQL',
        5432: 'PostgreSQL'
    }
    
    # WebSocket Configuration
    SOCKETIO_ASYNC_MODE = 'threading'
    SOCKETIO_CORS_ALLOWED_ORIGINS = '*'
    
    # Broadcast Update Interval (seconds)
    BROADCAST_INTERVAL = 1
    
    # API Rate Limits
    API_REQUESTS_PER_MINUTE = 60


class DevelopmentConfig(Config):
    """Development configuration"""
    DEBUG = True


class ProductionConfig(Config):
    """Production configuration"""
    DEBUG = False
    SOCKETIO_CORS_ALLOWED_ORIGINS = os.environ.get('ALLOWED_ORIGINS', '*').split(',')


# Configuration dictionary
config = {
    'development': DevelopmentConfig,
    'production': ProductionConfig,
    'default': DevelopmentConfig
}
