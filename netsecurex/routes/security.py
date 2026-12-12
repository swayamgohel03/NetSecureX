from flask import Blueprint, render_template, request, jsonify
from routes.auth import login_required
from security.password_analyzer import PasswordAnalyzer
from security.hash_generator import HashGenerator

security_bp = Blueprint('security', __name__)

@security_bp.route('/password-analyzer', methods=['GET', 'POST'])
@login_required
def password_analyzer():
    return render_template('password.html')

@security_bp.route('/api/analyze-password', methods=['POST'])
@login_required
def api_analyze_password():
    # Passwords strictly processed in memory; NEVER logged, saved, or persisted
    data = request.get_json(silent=True) or {}
    password = data.get('password', '')
    result = PasswordAnalyzer.analyze(password)
    return jsonify(result)

@security_bp.route('/hash-generator', methods=['GET', 'POST'])
@login_required
def hash_generator():
    return render_template('hashing.html')

@security_bp.route('/api/generate-hash', methods=['POST'])
@login_required
def api_generate_hash():
    data = request.get_json(silent=True) or {}
    text = data.get('text', '')
    result = HashGenerator.generate(text)
    return jsonify(result)
