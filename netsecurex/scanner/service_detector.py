class ServiceDetector:
    """
    Parses and categorizes detected network services.
    Provides clear architectural distinction between an empirical observation,
    a security consideration, and a hardening recommendation.
    """

    SERVICE_KNOWLEDGE = {
        "ftp": {
            "title": "File Transfer Protocol",
            "observation": "TCP port 21 is open and FTP service was detected.",
            "consideration": "FTP may expose credentials or data in transit depending on configuration and whether encryption (FTPS/SFTP) is utilized.",
            "recommendation": "Review whether FTP is required and consider a secure encrypted alternative."
        },
        "ssh": {
            "title": "Secure Shell Remote Administration",
            "observation": "TCP port 22 is open and SSH service was detected.",
            "consideration": "SSH is standard for secure administration, but exposed daemons are targets for brute-force attacks if password auth or outdated ciphers are active.",
            "recommendation": "Enforce key-based authentication, disable direct root login, and restrict access with firewall rules."
        },
        "telnet": {
            "title": "Telnet Terminal Protocol",
            "observation": "TCP port 23 is open and Telnet service was detected.",
            "consideration": "Telnet sends all credentials and session keystrokes unencrypted across network segments.",
            "recommendation": "Decommission Telnet immediately and migrate administration to SSHv2."
        },
        "http": {
            "title": "Hypertext Transfer Protocol",
            "observation": "TCP port 80 is open and HTTP web server was detected.",
            "consideration": "HTTP traffic is transmitted in plaintext, potentially subjecting session cookies and form inputs to eavesdropping if authenticated.",
            "recommendation": "Enable TLS/HTTPS (port 443) and implement HTTP Strict Transport Security (HSTS) with automatic redirection."
        },
        "https": {
            "title": "HTTP Secure over TLS",
            "observation": "TCP port 443 is open and HTTPS service was detected.",
            "consideration": "Transport layer encryption is present. Ensure modern TLS 1.2+ protocols and cipher suites are configured.",
            "recommendation": "Verify certificate validity, deprecate TLS 1.0/1.1, and verify that strong ciphers are enforced."
        },
        "mysql": {
            "title": "MySQL Database Server",
            "observation": "TCP port 3306 is open and MySQL service was detected.",
            "consideration": "Database listening on network interface. Direct exposure to non-trusted networks creates unnecessary attack surface.",
            "recommendation": "Bind MySQL strictly to 127.0.0.1 or internal private network interfaces; use SSH tunneling for remote management."
        },
        "postgresql": {
            "title": "PostgreSQL Database Server",
            "observation": "TCP port 5432 is open and PostgreSQL service was detected.",
            "consideration": "Relational database listener exposed. Requires strict pg_hba.conf configuration and SSL mode enforcement.",
            "recommendation": "Bind listener to localhost or dedicated application VPC; prohibit direct untrusted ingress."
        }
    }

    @classmethod
    def analyze_services(cls, ports_list: list) -> list:
        analyzed = []
        for p in ports_list:
            svc_name = (p.get('service_name') or 'unknown').lower()
            product = p.get('product') or ''
            version = p.get('version') or ''
            port_num = p.get('port_number', 0)
            state = p.get('state', 'unknown')

            knowledge = cls.SERVICE_KNOWLEDGE.get(svc_name)
            if not knowledge:
                # General fallback
                observation = f"TCP port {port_num} is {state} and service '{svc_name}' was detected ({product} {version}).".strip()
                consideration = "Review whether this service is authorized and required on this host."
                recommendation = "Investigate listening process, verify vendor patch level, and restrict firewall access."
                title = f"{svc_name.upper()} Service"
            else:
                title = knowledge['title']
                observation = f"{knowledge['observation']} ({product} {version})".strip()
                consideration = knowledge['consideration']
                recommendation = knowledge['recommendation']

            analyzed.append({
                "port_number": port_num,
                "protocol": p.get('protocol', 'TCP'),
                "state": state,
                "service_name": svc_name,
                "product": product,
                "version": version,
                "title": title,
                "observation": observation,
                "security_consideration": consideration,
                "recommendation": recommendation
            })

        return analyzed
