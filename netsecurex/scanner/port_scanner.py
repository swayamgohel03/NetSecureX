from scanner.nmap_scanner import NmapScanner

class PortScanner:
    """
    High-level port scanning controller.
    """
    @classmethod
    def scan_ports(cls, target: str, scan_type: str = "quick", custom_ports: str = "", authorization_confirmed: bool = False):
        return NmapScanner.scan(
            target=target,
            scan_type=scan_type,
            custom_ports=custom_ports,
            authorization_confirmed=authorization_confirmed
        )
