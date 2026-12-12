import os
from flask import Flask, render_template, redirect, url_for
from config import Config
from database.database import init_db
from database.models import UserModel
from routes.auth import auth_bp
from routes.dashboard import dashboard_bp
from routes.scanner import scanner_bp
from routes.security import security_bp
from routes.reports import reports_bp
from scanner.nmap_scanner import NmapScanner

def create_app():
    app = Flask(__name__)
    app.config.from_object(Config)

    # Initialize SQLite database schema
    with app.app_context():
        init_db()
        nmap_ok, nmap_info = NmapScanner.check_nmap_installed()
        print(f"[NetSecureX] Database initialized at: {Config.DATABASE_PATH}")
        print(f"[NetSecureX] Administrator accounts provisioned: {UserModel.count_users()}")
        print(f"[NetSecureX] Nmap status: {'READY (' + nmap_info + ')' if nmap_ok else 'NOT FOUND (Using Socket Fallback)'}")

    # Register blueprints
    app.register_blueprint(auth_bp)
    app.register_blueprint(dashboard_bp)
    app.register_blueprint(scanner_bp)
    app.register_blueprint(security_bp)
    app.register_blueprint(reports_bp)

    @app.errorhandler(404)
    def not_found(e):
        return render_template('base.html', error_title="404 Not Found", error_message="The requested resource was not found on this NetSecureX instance."), 404

    @app.errorhandler(500)
    def server_error(e):
        return render_template('base.html', error_title="500 Internal Server Error", error_message="A safe server error occurred. Check backend logs for diagnostics."), 500

    return app

app = create_app()

if __name__ == '__main__':
    port = int(os.environ.get('PORT', 5000))
    print(f"\n========================================================")
    print(f" NetSecureX — Network Security Assessment & Cyber Toolkit")
    print(f" Tagline: Analyze. Assess. Secure.")
    print(f" AUTHORIZED USE ONLY: Strict RFC 1918 Scope Enforced")
    print(f" Running locally on: http://127.0.0.1:{port}")
    print(f"========================================================\n")
    app.run(host='0.0.0.0', port=port, debug=False)
