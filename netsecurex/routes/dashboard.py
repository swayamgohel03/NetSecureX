from flask import Blueprint, render_template, jsonify
from routes.auth import login_required
from database.models import ScanModel
from scanner.nmap_scanner import NmapScanner

dashboard_bp = Blueprint('dashboard', __name__)

@dashboard_bp.route('/')
@dashboard_bp.route('/dashboard')
@login_required
def index():
    stats = ScanModel.get_dashboard_stats()
    nmap_installed, nmap_version = NmapScanner.check_nmap_installed()
    return render_template(
        'dashboard.html',
        stats=stats,
        nmap_installed=nmap_installed,
        nmap_version=nmap_version
    )

@dashboard_bp.route('/api/dashboard/stats')
@login_required
def api_stats():
    stats = ScanModel.get_dashboard_stats()
    nmap_installed, nmap_version = NmapScanner.check_nmap_installed()
    stats['nmap_status'] = {
        "installed": nmap_installed,
        "version": nmap_version
    }
    return jsonify(stats)
