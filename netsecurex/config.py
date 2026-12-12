import os

class Config:
    SECRET_KEY = os.environ.get('SECRET_KEY', 'netsecurex-btech-cybersecurity-secret-key-2026')
    BASE_DIR = os.path.abspath(os.path.dirname(__file__))
    DATABASE_PATH = os.path.join(BASE_DIR, 'database', 'netsecurex.db')
    
    # Authorized network scan scopes strictly enforced
    ALLOWED_TARGETS = [
        '127.0.0.1',
        'localhost',
        '10.0.0.0/8',
        '172.16.0.0/12',
        '192.168.0.0/16'
    ]
    
    # Scanner configuration
    NMAP_BINARY = os.environ.get('NMAP_PATH', '/usr/bin/nmap')
    SCAN_TIMEOUT_SECONDS = 45
    
    # Session security
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = 'Lax'
