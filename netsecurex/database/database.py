import sqlite3
import os
from config import Config

def get_db_connection():
    """Returns a connection to the SQLite database with row_factory configured."""
    os.makedirs(os.path.dirname(Config.DATABASE_PATH), exist_ok=True)
    conn = sqlite3.connect(Config.DATABASE_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn

def init_db():
    """
    Initializes SQLite database tables.
    Does NOT seed any default/hardcoded passwords or accounts.
    If no users exist, the application will prompt the administrator to set up the initial account.
    """
    conn = get_db_connection()
    cursor = conn.cursor()

    # Users table
    cursor.execute('''
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        role TEXT DEFAULT 'administrator',
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )
    ''')

    # Scans table
    cursor.execute('''
    CREATE TABLE IF NOT EXISTS scans (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        target TEXT NOT NULL,
        scan_type TEXT NOT NULL,
        scan_date TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        duration REAL DEFAULT 0.0,
        host_count INTEGER DEFAULT 0,
        open_port_count INTEGER DEFAULT 0,
        high_risk_count INTEGER DEFAULT 0,
        medium_risk_count INTEGER DEFAULT 0,
        low_risk_count INTEGER DEFAULT 0,
        informational_count INTEGER DEFAULT 0,
        raw_output TEXT
    )
    ''')

    # Hosts table
    cursor.execute('''
    CREATE TABLE IF NOT EXISTS hosts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        scan_id INTEGER NOT NULL,
        ip_address TEXT NOT NULL,
        hostname TEXT,
        status TEXT NOT NULL,
        mac_address TEXT,
        vendor TEXT,
        FOREIGN KEY (scan_id) REFERENCES scans (id) ON DELETE CASCADE
    )
    ''')

    # Ports table
    cursor.execute('''
    CREATE TABLE IF NOT EXISTS ports (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        scan_id INTEGER NOT NULL,
        host_id INTEGER,
        port_number INTEGER NOT NULL,
        protocol TEXT NOT NULL,
        state TEXT NOT NULL,
        service_name TEXT,
        product TEXT,
        version TEXT,
        extra_info TEXT,
        FOREIGN KEY (scan_id) REFERENCES scans (id) ON DELETE CASCADE,
        FOREIGN KEY (host_id) REFERENCES hosts (id) ON DELETE SET NULL
    )
    ''')

    # Findings table
    cursor.execute('''
    CREATE TABLE IF NOT EXISTS findings (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        scan_id INTEGER NOT NULL,
        finding_id TEXT NOT NULL,
        title TEXT NOT NULL,
        asset TEXT NOT NULL,
        evidence TEXT NOT NULL,
        security_concern TEXT NOT NULL,
        potential_impact TEXT NOT NULL,
        risk_level TEXT NOT NULL,
        recommendation TEXT NOT NULL,
        related_port INTEGER,
        related_service TEXT,
        FOREIGN KEY (scan_id) REFERENCES scans (id) ON DELETE CASCADE
    )
    ''')

    conn.commit()
    conn.close()

if __name__ == '__main__':
    init_db()
    print("Database initialized successfully at", Config.DATABASE_PATH)
