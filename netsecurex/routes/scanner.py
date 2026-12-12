from flask import Blueprint, render_template, request, jsonify
from routes.auth import login_required
from scanner.nmap_scanner import NmapScanner
from scanner.host_discovery import HostDiscovery
from scanner.service_detector import ServiceDetector
from security.risk_assessment import RiskAssessment
from database.models import ScanModel, HostModel, PortModel, FindingModel

scanner_bp = Blueprint('scanner', __name__)

@scanner_bp.route('/network-scanner')
@login_required
def network_scanner_page():
    installed, version = NmapScanner.check_nmap_installed()
    return render_template('scanner.html', nmap_installed=installed, nmap_version=version)

@scanner_bp.route('/host-discovery')
@login_required
def host_discovery_page():
    return render_template('discovery.html')

@scanner_bp.route('/service-analysis')
@login_required
def service_analysis_page():
    return render_template('service-analysis.html')

@scanner_bp.route('/security-assessment')
@login_required
def security_assessment_page():
    return render_template('assessment.html')

@scanner_bp.route('/api/scan', methods=['POST'])
@login_required
def api_scan():
    data = request.get_json(silent=True) or {}
    target = data.get('target', '').strip()
    scan_type = data.get('scan_type', 'quick')
    custom_ports = data.get('custom_ports', '').strip()
    auth_confirmed = bool(data.get('authorization_confirmed', False))

    if not auth_confirmed:
        return jsonify({
            "success": False,
            "error": "MANDATORY: You must confirm explicit authorization before initiating any scan."
        }), 400

    # Execute scanner
    scan_result = NmapScanner.scan(
        target=target,
        scan_type=scan_type,
        custom_ports=custom_ports,
        authorization_confirmed=auth_confirmed
    )

    if not scan_result.get('success'):
        return jsonify(scan_result), 400

    # Run Rule-based Assessment Engine on discovered open ports
    ports_data = scan_result.get('ports', [])
    assessment = RiskAssessment.evaluate_scan(ports_data)
    findings = assessment.get('findings', [])
    counts = assessment.get('counts', {})

    # Save to SQLite Database
    scan_id = ScanModel.create(
        target=scan_result['target'],
        scan_type=scan_type,
        duration=scan_result.get('duration', 0.0),
        host_count=scan_result.get('host_count', 1),
        open_port_count=scan_result.get('open_port_count', 0),
        high_risk=counts.get('HIGH', 0),
        medium_risk=counts.get('MEDIUM', 0),
        low_risk=counts.get('LOW', 0),
        info_risk=counts.get('INFORMATIONAL', 0),
        raw_output=scan_result.get('raw_output', '')
    )

    # Save discovered hosts
    host_map = {}
    for h in scan_result.get('hosts', []):
        hid = HostModel.create(
            scan_id=scan_id,
            ip_address=h.get('ip_address', target),
            hostname=h.get('hostname', 'unknown'),
            status=h.get('status', 'up'),
            mac_address=h.get('mac_address'),
            vendor=h.get('vendor')
        )
        host_map[h.get('ip_address', target)] = hid

    # Save open ports
    primary_hid = list(host_map.values())[0] if host_map else None
    for p in ports_data:
        PortModel.create(
            scan_id=scan_id,
            host_id=primary_hid,
            port_number=p.get('port_number', 0),
            protocol=p.get('protocol', 'TCP'),
            state=p.get('state', 'unknown'),
            service_name=p.get('service_name', ''),
            product=p.get('product', ''),
            version=p.get('version', ''),
            extra_info=p.get('extra_info', '')
        )

    # Save findings
    for f in findings:
        FindingModel.create(
            scan_id=scan_id,
            finding_id=f.get('finding_id'),
            title=f.get('title'),
            asset=f.get('asset'),
            evidence=f.get('evidence'),
            concern=f.get('security_concern'),
            impact=f.get('potential_impact'),
            risk=f.get('risk_level'),
            recommendation=f.get('recommendation'),
            port=f.get('related_port'),
            service=f.get('related_service')
        )

    # Generate detailed service breakdown
    services_analysis = ServiceDetector.analyze_services(ports_data)

    response_payload = {
        **scan_result,
        "scan_id": scan_id,
        "assessment": assessment,
        "services_analysis": services_analysis
    }

    return jsonify(response_payload)

@scanner_bp.route('/api/discovery', methods=['POST'])
@login_required
def api_discovery():
    data = request.get_json(silent=True) or {}
    target = data.get('target', '').strip()
    auth_confirmed = bool(data.get('authorization_confirmed', False))

    res = HostDiscovery.discover(target, auth_confirmed)
    if not res.get('success'):
        return jsonify(res), 400
    return jsonify(res)
