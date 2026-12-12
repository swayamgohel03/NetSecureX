import unittest
import sys
import os
from werkzeug.security import check_password_hash

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
from database.database import init_db, get_db_connection
from database.models import UserModel
from app import create_app
from security.password_analyzer import PasswordAnalyzer

class TestAuthAndFirstRunSetup(unittest.TestCase):

    def setUp(self):
        # Set up a test client with testing mode
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['SECRET_KEY'] = 'test-secret-key'
        self.client = self.app.test_client()

        # Clear users table before each test for isolated testing
        conn = get_db_connection()
        conn.execute("DELETE FROM users")
        conn.commit()
        conn.close()

    def test_setup_redirect_when_no_users(self):
        """When 0 users exist, any protected or login route must redirect to /setup."""
        res = self.client.get('/login', follow_redirects=False)
        self.assertEqual(res.status_code, 302)
        self.assertIn('/setup', res.headers.get('Location', ''))

        res_dash = self.client.get('/dashboard', follow_redirects=False)
        self.assertEqual(res_dash.status_code, 302)
        self.assertIn('/setup', res_dash.headers.get('Location', ''))

    def test_setup_page_renders_when_no_users(self):
        """When 0 users exist, GET /setup renders HTTP 200 setup template."""
        res = self.client.get('/setup')
        self.assertEqual(res.status_code, 200)
        self.assertIn(b'First-Run Security Setup', res.data)

    def test_setup_validation_mismatched_passwords(self):
        """Setup fails if password and confirmation do not match."""
        res = self.client.post('/setup', data={
            'username': 'admin_auditor',
            'password': 'SecureP@ssword2026!',
            'confirm_password': 'DifferentPassword2026!'
        }, follow_redirects=True)
        self.assertIn(b'Passwords do not match', res.data)
        self.assertEqual(UserModel.count_users(), 0)

    def test_setup_validation_weak_password(self):
        """Setup fails if password is weak (fails minimum complexity)."""
        res = self.client.post('/setup', data={
            'username': 'admin_auditor',
            'password': '12345',
            'confirm_password': '12345'
        }, follow_redirects=True)
        self.assertIn(b'does not meet required strength', res.data)
        self.assertEqual(UserModel.count_users(), 0)

    def test_setup_success_and_hash_storage(self):
        """Valid setup creates user with secure Werkzeug hash (never plaintext) and logs in."""
        test_pw = 'V3ry$ecur3LabP@ss2026'
        res = self.client.post('/setup', data={
            'username': 'sysadmin_lab',
            'password': test_pw,
            'confirm_password': test_pw
        }, follow_redirects=True)
        
        self.assertEqual(UserModel.count_users(), 1)
        user = UserModel.get_by_username('sysadmin_lab')
        self.assertIsNotNone(user)
        # Verify plaintext is NEVER stored
        self.assertNotEqual(user['password_hash'], test_pw)
        # Verify Werkzeug check_password_hash validates correctly
        self.assertTrue(check_password_hash(user['password_hash'], test_pw))
        # Verify user is redirected to dashboard
        self.assertIn(b'Dashboard', res.data)

    def test_setup_disabled_once_user_exists(self):
        """Once an administrator is created, /setup is permanently disabled and redirects to /login."""
        # Provision admin
        UserModel.create(
            username='admin_fixed',
            password_hash='scrypt:32768:8:1$test$fakehash',
            role='administrator'
        )
        self.assertEqual(UserModel.count_users(), 1)

        # Attempt to access /setup
        res = self.client.get('/setup', follow_redirects=False)
        self.assertEqual(res.status_code, 302)
        self.assertIn('/login', res.headers.get('Location', ''))

        # Attempt POST to /setup
        post_res = self.client.post('/setup', data={
            'username': 'attacker',
            'password': 'StrongPassword123!',
            'confirm_password': 'StrongPassword123!'
        }, follow_redirects=False)
        self.assertEqual(post_res.status_code, 302)
        self.assertIn('/login', post_res.headers.get('Location', ''))
        # User count remains 1
        self.assertEqual(UserModel.count_users(), 1)

    def test_login_flow(self):
        """Verifies standard login authentication against created administrator account."""
        test_pw = 'Audit0rMasterKey99!'
        from werkzeug.security import generate_password_hash
        UserModel.create(
            username='auditor_user',
            password_hash=generate_password_hash(test_pw),
            role='administrator'
        )

        # Failed login
        fail_res = self.client.post('/login', data={
            'username': 'auditor_user',
            'password': 'WrongPassword123'
        }, follow_redirects=True)
        self.assertIn(b'Invalid credentials', fail_res.data)

        # Successful login
        success_res = self.client.post('/login', data={
            'username': 'auditor_user',
            'password': test_pw
        }, follow_redirects=True)
        self.assertIn(b'Welcome back', success_res.data)

if __name__ == '__main__':
    unittest.main()
