from flask import Blueprint, render_template, request, redirect, url_for, session, flash, jsonify
from werkzeug.security import check_password_hash, generate_password_hash
from database.models import UserModel
from security.password_analyzer import PasswordAnalyzer
from functools import wraps

auth_bp = Blueprint('auth', __name__)

def setup_required(f):
    """Redirects to /setup if no administrator user has been provisioned yet."""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if UserModel.count_users() == 0:
            return redirect(url_for('auth.setup'))
        return f(*args, **kwargs)
    return decorated_function

def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        # First ensure setup is complete
        if UserModel.count_users() == 0:
            if request.headers.get('X-Requested-With') == 'XMLHttpRequest' or request.is_json:
                return jsonify({"error": "Setup required. No administrator provisioned."}), 403
            return redirect(url_for('auth.setup'))

        if 'user_id' not in session:
            if request.headers.get('X-Requested-With') == 'XMLHttpRequest' or request.is_json:
                return jsonify({"error": "Unauthorized. Please log in."}), 401
            flash("Please log in to access NetSecureX.", "warning")
            return redirect(url_for('auth.login'))
        return f(*args, **kwargs)
    return decorated_function

@auth_bp.route('/setup', methods=['GET', 'POST'])
def setup():
    # If an admin user already exists, first-run setup is permanently disabled
    if UserModel.count_users() > 0:
        flash("Administrator account is already provisioned. Initial setup is disabled.", "info")
        return redirect(url_for('auth.login'))

    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        confirm_password = request.form.get('confirm_password', '')

        # 1. Presence check
        if not username or not password or not confirm_password:
            flash("All fields (username, password, and confirmation) are required.", "danger")
            return render_template('setup.html')

        # 2. Username format validation
        if len(username) < 3 or not username.replace('_', '').isalnum():
            flash("Username must be at least 3 characters and contain only letters, numbers, or underscores.", "danger")
            return render_template('setup.html')

        # 3. Password confirmation match
        if password != confirm_password:
            flash("Passwords do not match. Please verify your confirmation password.", "danger")
            return render_template('setup.html')

        # 4. Password strength validation using PasswordAnalyzer
        analysis = PasswordAnalyzer.analyze(password)
        if analysis['category'] in ['VERY WEAK', 'WEAK'] or analysis['length'] < 10:
            reasons = "; ".join(analysis.get('suggestions', []))
            flash(f"Administrator password does not meet required strength criteria: {reasons}", "danger")
            return render_template('setup.html')

        # 5. Store only salted hash using Werkzeug (Never plaintext)
        password_hash = generate_password_hash(password)
        user_id = UserModel.create(username=username, password_hash=password_hash, role='administrator')

        # Log analyst in automatically
        session['user_id'] = user_id
        session['username'] = username
        session['role'] = 'administrator'

        flash(f"Administrator account '{username}' successfully created. Welcome to NetSecureX!", "success")
        return redirect(url_for('dashboard.index'))

    return render_template('setup.html')

@auth_bp.route('/login', methods=['GET', 'POST'])
def login():
    # If no administrator exists, redirect to setup
    if UserModel.count_users() == 0:
        return redirect(url_for('auth.setup'))

    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')

        if not username or not password:
            flash("Please enter both username and password.", "danger")
            return render_template('login.html')

        user = UserModel.get_by_username(username)
        if user and check_password_hash(user['password_hash'], password):
            session['user_id'] = user['id']
            session['username'] = user['username']
            session['role'] = user['role']
            flash(f"Welcome back, {user['username']}! Operational scope: Authorized private targets only.", "success")
            return redirect(url_for('dashboard.index'))
        else:
            flash("Invalid credentials. Please verify your username and password.", "danger")

    return render_template('login.html')

@auth_bp.route('/logout')
def logout():
    session.clear()
    flash("You have been safely logged out.", "info")
    return redirect(url_for('auth.login'))

@auth_bp.route('/api/auth/status')
def status():
    has_users = UserModel.count_users() > 0
    if 'user_id' in session:
        return jsonify({
            "authenticated": True,
            "setup_complete": has_users,
            "username": session.get('username'),
            "role": session.get('role')
        })
    return jsonify({
        "authenticated": False,
        "setup_complete": has_users
    })
