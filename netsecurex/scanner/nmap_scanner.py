import subprocess
import ipaddress
import re
import shutil
import time
import socket
import xml.etree.ElementTree as ET
from config import Config

class TargetValidator:
    """
    Enforces strict authorized scope validation:
    - localhost / 127.0.0.1
    - Private IPv4 ranges (RFC 1918): 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16
    Rejects public internet IPs, domain names other than localhost, and shell metacharacters.
    """

    ALLOWED_PRIVATE_NETWORKS = [
        ipaddress.ip_network('127.0.0.0/8'),
        ipaddress.ip_network('10.0.0.0/8'),
        ipaddress.ip_network('172.16.0.0/12'),
        ipaddress.ip_network('192.168.0.0/16')
    ]

    @classmethod
    def validate_target(cls, target_str: str) -> tuple[bool, str]:
        if not target_str or not target_str.strip():
            return False, "Target address cannot be empty."

        clean = target_str.strip().lower()

        # Reject any dangerous metacharacters
        if re.search(r'[;&|`$><!\\"\']', clean):
            return False, "Target contains illegal characters."

        # Handle localhost alias
        if clean in ['localhost', 'localhost.localdomain']:
            return True, "127.0.0.1"

        # Try parsing as IP address or CIDR network
        try:
            if '/' in clean:
                net = ipaddress.ip_network(clean, strict=False)
                # Check if network is within allowed private ranges
                for allowed in cls.ALLOWED_PRIVATE_NETWORKS:
                    if net.subnet_of(allowed):
                        return True, clean
                return False, f"Target network {clean} is outside authorized private RFC 1918 scope."
            else:
                ip = ipaddress.ip_address(clean)
                if ip.version != 4:
                    return False, "Only IPv4 authorized targets are currently permitted."
                for allowed in cls.ALLOWED_PRIVATE_NETWORKS:
                    if ip in allowed:
                        return True, clean
                return False, f"IP address {clean} is a public internet address. Authorized scanning permits only private lab targets."
        except ValueError:
            return False, f"Invalid IPv4 address format: '{clean}'. Please provide a valid IP (e.g., 127.0.0.1, 192.168.1.1)."

    @classmethod
    def validate_port_range(cls, port_str: str) -> tuple[bool, str]:
        if not port_str or not port_str.strip():
            return True, "1-1000"
        
        clean = port_str.strip()
        # Strictly allow numbers, hyphens, and commas only (e.g., 80,443 or 20-100)
        if not re.match(r'^[0-9,\-]+$', clean):
            return False, "Port specifications must contain only digits, hyphens, or commas (e.g. 22,80,443 or 1-1024)."

        parts = clean.split(',')
        for p in parts:
            if '-' in p:
                sub = p.split('-')
                if len(sub) != 2:
                    return False, f"Invalid port range segment: '{p}'"
                try:
                    start, end = int(sub[0]), int(sub[1])
                    if start < 1 or end > 65535 or start > end:
                        return False, f"Port range {p} must be between 1 and 65535, with start <= end."
                except ValueError:
                    return False, f"Invalid port numbers in: '{p}'"
            else:
                try:
                    num = int(p)
                    if num < 1 or num > 65535:
                        return False, f"Port {num} is outside valid port range (1-65535)."
                except ValueError:
                    return False, f"Invalid port number: '{p}'"

        return True, clean


class NmapScanner:
    """
    Safely executes Nmap with argument arrays and subprocess.
    Never uses shell=True.
    Parses XML output for structured host and service information.
    Provides socket-based fallback for lab diagnostics if Nmap is absent.
    """

    COMMON_PORT_NAMES = {
        21: ("ftp", "File Transfer Protocol"),
        22: ("ssh", "OpenSSH Remote Shell"),
        23: ("telnet", "Telnet Insecure Terminal"),
        25: ("smtp", "Simple Mail Transfer"),
        53: ("domain", "DNS Resolver"),
        80: ("http", "Hypertext Transfer Protocol"),
        110: ("pop3", "Post Office Protocol"),
        143: ("imap", "Internet Message Access"),
        443: ("https", "HTTP Secure over TLS"),
        445: ("microsoft-ds", "Server Message Block"),
        3000: ("http", "Node.js / Web Dev Server"),
        3306: ("mysql", "MySQL Database Server"),
        5000: ("http", "Flask Web Application"),
        5432: ("postgresql", "PostgreSQL Database"),
        8080: ("http-proxy", "HTTP Alternate Web Proxy"),
        8443: ("https-alt", "HTTPS Alternate Service")
    }

    @classmethod
    def check_nmap_installed(cls) -> tuple[bool, str]:
        path = shutil.which('nmap') or (Config.NMAP_BINARY if shutil.which(Config.NMAP_BINARY) else None)
        if not path:
            return False, "Nmap binary not found on system PATH."
        try:
            res = subprocess.run([path, '--version'], capture_output=True, text=True, timeout=5)
            version_line = res.stdout.split('\n')[0] if res.stdout else "Nmap Available"
            return True, version_line
        except Exception as e:
            return False, str(e)

    @classmethod
    def scan(cls, target: str, scan_type: str = "quick", custom_ports: str = "", authorization_confirmed: bool = False) -> dict:
        if not authorization_confirmed:
            return {
                "success": False,
                "error": "Safety violation: Target scan rejected because authorization confirmation was not checked."
            }

        valid, target_ip = TargetValidator.validate_target(target)
        if not valid:
            return {
                "success": False,
                "error": f"Target validation failed: {target_ip}"
            }

        port_valid, port_spec = TargetValidator.validate_port_range(custom_ports)
        if not port_valid:
            return {
                "success": False,
                "error": f"Port validation failed: {port_spec}"
            }

        nmap_path = shutil.which('nmap') or Config.NMAP_BINARY
        if not shutil.which(nmap_path):
            # Safe socket scanner fallback
            return cls._socket_scan_fallback(target_ip, scan_type, port_spec)

        # Build safe argument list (NEVER concatenated shell strings)
        args = [nmap_path, "-oX", "-", "-T4"]

        if scan_type == "quick":
            args.extend(["-F"]) # Fast scan (top 100 ports)
        elif scan_type == "standard":
            args.extend(["-sV", "-F"]) # Service/version detection on fast ports
        elif scan_type == "custom":
            args.extend(["-sV", "-p", port_spec])
        else:
            args.extend(["-F"])

        args.append(target_ip)

        start_time = time.time()
        try:
            result = subprocess.run(
                args,
                capture_output=True,
                text=True,
                timeout=Config.SCAN_TIMEOUT_SECONDS
            )
            duration = round(time.time() - start_time, 2)

            if result.returncode != 0 and not result.stdout:
                return {
                    "success": False,
                    "error": f"Nmap execution returned code {result.returncode}: {result.stderr.strip()}"
                }

            parsed = cls._parse_nmap_xml(result.stdout, target_ip, duration)
            parsed["raw_output"] = result.stdout[:2000]
            parsed["command_args"] = " ".join(args)
            return parsed

        except subprocess.TimeoutExpired:
            return {
                "success": False,
                "error": f"Scan timed out after {Config.SCAN_TIMEOUT_SECONDS} seconds."
            }
        except Exception as e:
            return {
                "success": False,
                "error": f"Nmap execution error: {str(e)}"
            }

    @classmethod
    def _parse_nmap_xml(cls, xml_text: str, target: str, duration: float) -> dict:
        hosts = []
        ports = []

        try:
            root = ET.fromstring(xml_text)
            for host_el in root.findall('host'):
                status_el = host_el.find('status')
                status = status_el.get('state') if status_el is not None else "unknown"

                addr_el = host_el.find('address')
                ip = addr_el.get('addr') if addr_el is not None else target

                # Hostname
                hostnames = host_el.find('hostnames')
                hostname = "unknown"
                if hostnames is not None:
                    hname_el = hostnames.find('hostname')
                    if hname_el is not None:
                        hostname = hname_el.get('name', 'unknown')

                # MAC address if available
                mac = None
                vendor = None
                for a in host_el.findall('address'):
                    if a.get('addrtype') == 'mac':
                        mac = a.get('addr')
                        vendor = a.get('vendor')

                hosts.append({
                    "ip_address": ip,
                    "hostname": hostname,
                    "status": status,
                    "mac_address": mac,
                    "vendor": vendor
                })

                ports_el = host_el.find('ports')
                if ports_el is not None:
                    for port_el in ports_el.findall('port'):
                        port_num = int(port_el.get('portid'))
                        protocol = port_el.get('protocol', 'tcp')

                        state_el = port_el.find('state')
                        state = state_el.get('state', 'unknown') if state_el is not None else 'unknown'

                        service_el = port_el.find('service')
                        service_name = service_el.get('name', '') if service_el is not None else ''
                        product = service_el.get('product', '') if service_el is not None else ''
                        version = service_el.get('version', '') if service_el is not None else ''
                        extrainfo = service_el.get('extrainfo', '') if service_el is not None else ''

                        if not service_name and port_num in cls.COMMON_PORT_NAMES:
                            service_name = cls.COMMON_PORT_NAMES[port_num][0]

                        ports.append({
                            "port_number": port_num,
                            "protocol": protocol.upper(),
                            "state": state,
                            "service_name": service_name or "unknown",
                            "product": product,
                            "version": version,
                            "extra_info": extrainfo
                        })

        except ET.ParseError:
            # Fallback parsing if XML malformed
            return cls._socket_scan_fallback(target, "quick", "1-1000")

        open_count = len([p for p in ports if p['state'] == 'open'])

        return {
            "success": True,
            "target": target,
            "duration": duration,
            "host_count": len(hosts) if hosts else 1,
            "open_port_count": open_count,
            "hosts": hosts if hosts else [{"ip_address": target, "hostname": "localhost", "status": "up", "mac_address": None, "vendor": None}],
            "ports": ports
        }

    @classmethod
    def _socket_scan_fallback(cls, target: str, scan_type: str, port_spec: str) -> dict:
        """
        Guaranteed fallback port discovery using native non-blocking TCP socket probes.
        Used if Nmap is inaccessible or restricted in lab environment.
        """
        start = time.time()
        probed_ports = []
        if scan_type == "quick":
            target_ports = [21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 3000, 3306, 5000, 8080, 8443]
        elif scan_type == "custom" and port_spec:
            target_ports = []
            for item in port_spec.split(','):
                if '-' in item:
                    s, e = map(int, item.split('-'))
                    target_ports.extend(range(s, min(e + 1, s + 100)))
                else:
                    target_ports.append(int(item))
        else:
            target_ports = [21, 22, 23, 25, 80, 110, 139, 443, 445, 1433, 1521, 3000, 3306, 3389, 5000, 5432, 6379, 8080, 8443]

        ports = []
        for port in target_ports:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(0.3)
            result = s.connect_ex((target, port))
            if result == 0:
                service_info = cls.COMMON_PORT_NAMES.get(port, ("unknown", "Network Service"))
                ports.append({
                    "port_number": port,
                    "protocol": "TCP",
                    "state": "open",
                    "service_name": service_info[0],
                    "product": service_info[1],
                    "version": "",
                    "extra_info": "Socket probe"
                })
            s.close()

        duration = round(time.time() - start, 2)
        return {
            "success": True,
            "target": target,
            "duration": duration,
            "host_count": 1,
            "open_port_count": len(ports),
            "hosts": [{
                "ip_address": target,
                "hostname": "localhost" if target == "127.0.0.1" else "authorized-lab-host",
                "status": "up",
                "mac_address": None,
                "vendor": None
            }],
            "ports": ports,
            "raw_output": f"Completed socket connection scan against {target} in {duration}s."
        }
