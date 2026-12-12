from flask import Blueprint, render_template, request, jsonify, redirect, url_for, flash
from routes.auth import login_required
from database.models import ScanModel
from security.recommendations import SecurityRecommendations

reports_bp = Blueprint('reports', __name__)

@reports_bp.route('/history')
@login_required
def history():
    scans = ScanModel.get_all()
    return render_template('history.html', scans=scans)

@reports_bp.route('/report/<int:scan_id>')
@login_required
def view_report(scan_id):
    data = ScanModel.get_by_id(scan_id)
    if not data:
        flash("Scan record not found in database.", "danger")
        return redirect(url_for('reports.history'))
    
    summary_recs = SecurityRecommendations.get_summary_recommendations(data['findings'])
    core_principles = SecurityRecommendations.CORE_SECURITY_PRINCIPLES

    return render_template(
        'report.html',
        data=data,
        scan=data['scan'],
        hosts=data['hosts'],
        ports=data['ports'],
        findings=data['findings'],
        recommendations=summary_recs,
        principles=core_principles
    )

@reports_bp.route('/api/scans')
@login_required
def api_get_scans():
    scans = ScanModel.get_all()
    return jsonify([dict(s) for s in scans])

@reports_bp.route('/api/scans/<int:scan_id>')
@login_required
def api_get_scan_details(scan_id):
    data = ScanModel.get_by_id(scan_id)
    if not data:
        return jsonify({"error": "Scan not found"}), 404
    return jsonify(data)

@reports_bp.route('/api/scans/<int:scan_id>', methods=['DELETE'])
@login_required
def api_delete_scan(scan_id):
    ScanModel.delete(scan_id)
    return jsonify({"success": True, "message": f"Scan #{scan_id} deleted."})

@reports_bp.route('/about')
def about():
    return render_template('about.html')
