from database.database import get_db_connection

class UserModel:
    @staticmethod
    def get_by_username(username):
        conn = get_db_connection()
        user = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        conn.close()
        return user

    @staticmethod
    def count_users():
        conn = get_db_connection()
        count = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        conn.close()
        return count

    @staticmethod
    def create(username, password_hash, role='administrator'):
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute(
            "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
            (username, password_hash, role)
        )
        conn.commit()
        user_id = cursor.lastrowid
        conn.close()
        return user_id

class ScanModel:
    @staticmethod
    def create(target, scan_type, duration, host_count, open_port_count,
               high_risk, medium_risk, low_risk, info_risk, raw_output=""):
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute('''
            INSERT INTO scans 
            (target, scan_type, duration, host_count, open_port_count,
             high_risk_count, medium_risk_count, low_risk_count, informational_count, raw_output)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ''', (target, scan_type, duration, host_count, open_port_count,
              high_risk, medium_risk, low_risk, info_risk, raw_output))
        conn.commit()
        scan_id = cursor.lastrowid
        conn.close()
        return scan_id

    @staticmethod
    def get_all():
        conn = get_db_connection()
        scans = conn.execute("SELECT * FROM scans ORDER BY scan_date DESC").fetchall()
        conn.close()
        return scans

    @staticmethod
    def get_by_id(scan_id):
        conn = get_db_connection()
        scan = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
        if not scan:
            conn.close()
            return None
        hosts = conn.execute("SELECT * FROM hosts WHERE scan_id = ?", (scan_id,)).fetchall()
        ports = conn.execute("SELECT * FROM ports WHERE scan_id = ?", (scan_id,)).fetchall()
        findings = conn.execute("SELECT * FROM findings WHERE scan_id = ?", (scan_id,)).fetchall()
        conn.close()
        return {
            "scan": dict(scan),
            "hosts": [dict(h) for h in hosts],
            "ports": [dict(p) for p in ports],
            "findings": [dict(f) for f in findings]
        }

    @staticmethod
    def delete(scan_id):
        conn = get_db_connection()
        conn.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
        conn.commit()
        conn.close()

    @staticmethod
    def get_dashboard_stats():
        conn = get_db_connection()
        total_scans = conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
        hosts_discovered = conn.execute("SELECT COUNT(DISTINCT ip_address) FROM hosts").fetchone()[0]
        open_ports = conn.execute("SELECT COUNT(*) FROM ports WHERE state = 'open'").fetchone()[0]
        services_detected = conn.execute("SELECT COUNT(DISTINCT service_name) FROM ports WHERE service_name IS NOT NULL AND service_name != ''").fetchone()[0]
        high_risk = conn.execute("SELECT COUNT(*) FROM findings WHERE risk_level = 'HIGH'").fetchone()[0]
        medium_risk = conn.execute("SELECT COUNT(*) FROM findings WHERE risk_level = 'MEDIUM'").fetchone()[0]
        low_risk = conn.execute("SELECT COUNT(*) FROM findings WHERE risk_level = 'LOW'").fetchone()[0]
        info_risk = conn.execute("SELECT COUNT(*) FROM findings WHERE risk_level = 'INFORMATIONAL'").fetchone()[0]
        
        # Port state distribution
        ports_open = conn.execute("SELECT COUNT(*) FROM ports WHERE state = 'open'").fetchone()[0]
        ports_closed = conn.execute("SELECT COUNT(*) FROM ports WHERE state = 'closed'").fetchone()[0]
        ports_filtered = conn.execute("SELECT COUNT(*) FROM ports WHERE state = 'filtered'").fetchone()[0]
        
        # Recent scans
        recent_scans = conn.execute("SELECT * FROM scans ORDER BY scan_date DESC LIMIT 5").fetchall()
        conn.close()

        return {
            "total_scans": total_scans,
            "hosts_discovered": hosts_discovered,
            "open_ports": open_ports,
            "services_detected": services_detected,
            "high_risk": high_risk,
            "medium_risk": medium_risk,
            "low_risk": low_risk,
            "info_risk": info_risk,
            "port_states": {
                "open": ports_open,
                "closed": ports_closed,
                "filtered": ports_filtered
            },
            "recent_scans": [dict(s) for s in recent_scans]
        }

class HostModel:
    @staticmethod
    def create(scan_id, ip_address, hostname="unknown", status="up", mac_address=None, vendor=None):
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute('''
            INSERT INTO hosts (scan_id, ip_address, hostname, status, mac_address, vendor)
            VALUES (?, ?, ?, ?, ?, ?)
        ''', (scan_id, ip_address, hostname, status, mac_address, vendor))
        conn.commit()
        host_id = cursor.lastrowid
        conn.close()
        return host_id

class PortModel:
    @staticmethod
    def create(scan_id, host_id, port_number, protocol, state, service_name, product="", version="", extra_info=""):
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute('''
            INSERT INTO ports 
            (scan_id, host_id, port_number, protocol, state, service_name, product, version, extra_info)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        ''', (scan_id, host_id, port_number, protocol, state, service_name, product, version, extra_info))
        conn.commit()
        port_id = cursor.lastrowid
        conn.close()
        return port_id

class FindingModel:
    @staticmethod
    def create(scan_id, finding_id, title, asset, evidence, concern, impact, risk, recommendation, port=None, service=None):
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute('''
            INSERT INTO findings 
            (scan_id, finding_id, title, asset, evidence, security_concern, potential_impact, risk_level, recommendation, related_port, related_service)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ''', (scan_id, finding_id, title, asset, evidence, concern, impact, risk, recommendation, port, service))
        conn.commit()
        finding_db_id = cursor.lastrowid
        conn.close()
        return finding_db_id
