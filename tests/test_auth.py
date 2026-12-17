"""Integration tests in a disposable PostgreSQL schema, never the live tables.

Run in the Ubuntu VM: python3 -m unittest discover -s tests -v
"""
import importlib
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import unittest
import uuid
from unittest.mock import patch

import psycopg2
from psycopg2 import sql
from psycopg2.extras import Json
from werkzeug.security import check_password_hash, generate_password_hash


class AccessControlTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.schema = 'auth_test_' + uuid.uuid4().hex[:16]
        cls.temporary = tempfile.TemporaryDirectory(prefix='idps-auth-test-')
        cls.environment = {key: os.environ.get(key) for key in ['FYP_DB_SCHEMA', 'FYP_SESSION_KEY_FILE', 'FYP_BOOTSTRAP_ADMIN_PASSWORD', 'FYP_COOKIE_SECURE']}
        cls.control = psycopg2.connect(dbname=os.environ.get('FYP_DB_NAME', 'fyp_idps'),
                                      user=os.environ.get('FYP_DB_USER', 'vboxuser'),
                                      host=os.environ.get('FYP_DB_HOST', '/var/run/postgresql'))
        cls.control.autocommit = True
        with cls.control.cursor() as cursor:
            cursor.execute(sql.SQL('CREATE SCHEMA {}').format(sql.Identifier(cls.schema)))
        os.environ.update(FYP_DB_SCHEMA=cls.schema, FYP_SESSION_KEY_FILE=str(Path(cls.temporary.name) / 'session.key'),
                          FYP_BOOTSTRAP_ADMIN_PASSWORD='admin', FYP_COOKIE_SECURE='0')
        sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'app'))
        cls.op = importlib.import_module('operational')
        cls.op.app.config['TESTING'] = True
        cls.op.app.add_url_rule('/api/unmapped-test', 'unmapped_test', lambda: 'must be denied')
        cls.hashes = {name: generate_password_hash('admin' if name == 'admin' else 'test-Password-42!', method='scrypt')
                      for name in ['admin', 'analyst', 'approver', 'viewer']}
        cls.lab = importlib.import_module('lab_routes')
        cls.lab_root = Path(cls.temporary.name)
        (cls.lab_root / 'hms-credentials.json').write_text(json.dumps({'username': 'admin', 'password': 'admin'}))

    @classmethod
    def tearDownClass(cls):
        # Only the unique test schema created by this class may be removed.
        assert cls.schema.startswith('auth_test_') and re.fullmatch(r'auth_test_[0-9a-f]{16}', cls.schema)
        with cls.control.cursor() as cursor:
            cursor.execute(sql.SQL('DROP SCHEMA {} CASCADE').format(sql.Identifier(cls.schema)))
        cls.control.close()
        cls.temporary.cleanup()
        for key, value in cls.environment.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value

    def setUp(self):
        self.op.query('DELETE FROM incidents')
        self.op.query('DELETE FROM audit')
        self.op.query('DELETE FROM dashboard_sessions')
        self.op.query('DELETE FROM dashboard_users')
        self.op.query('DELETE FROM dashboard_login_attempts')
        self.users = {}
        for role, hashed in self.hashes.items():
            self.users[role] = self.op.query('''INSERT INTO dashboard_users(username,password_hash,role)
                VALUES (%s,%s,%s) RETURNING id''', (role, hashed, role), True)['id']
        self.health_patch = patch.object(self.op, 'lab_health', return_value={'database': 'test', 'enforcement': 'none'})
        self.health_patch.start()
        self.root_patch = patch.object(self.lab, 'ROOT', self.lab_root)
        self.root_patch.start()

    def tearDown(self):
        self.root_patch.stop()
        self.health_patch.stop()

    def form_token(self, browser):
        response = browser.get('/login')
        self.assertEqual(response.status_code, 200)
        return re.search(rb'name="csrf" value="([^"]+)"', response.data)[1].decode()

    def login(self, username='admin', password=None):
        browser = self.op.app.test_client()
        response = browser.post('/login', data={'username': username, 'password': password or ('admin' if username == 'admin' else 'test-Password-42!'), 'csrf': self.form_token(browser)})
        self.assertEqual(response.status_code, 302)
        me = browser.get('/api/auth/me')
        self.assertEqual(me.status_code, 200)
        return browser, me.json['csrf']

    def post(self, browser, csrf, path, body):
        return browser.post(path, json=body, headers={'X-CSRF-Token': csrf})

    def incident(self, tier='B', source_tier='C', status='new'):
        return self.op.query('INSERT INTO incidents(data,status) VALUES (%s,%s) RETURNING id',
                             (Json({'title': 'TEST ONLY', 'tier': tier, 'source_tier': source_tier, 'risk': 78}), status), True)['id']

    def test_anonymous_reads_and_writes_require_login(self):
        browser = self.op.app.test_client()
        self.assertEqual(browser.get('/').status_code, 302)
        for path in ['/api/state', '/api/auth/me', '/api/users', '/api/lab/status']:
            self.assertEqual(browser.get(path).status_code, 401, path)
        for path in ['/api/assets', '/api/import', '/api/demo', '/api/lab/run', '/api/lab/credentials', '/api/auth/logout']:
            self.assertEqual(browser.post(path, json={}).status_code, 401, path)

    def test_login_and_mutations_require_csrf(self):
        browser = self.op.app.test_client()
        self.assertEqual(browser.post('/login', data={'username': 'admin', 'password': 'admin'}).status_code, 403)
        browser, token = self.login()
        self.assertEqual(browser.post('/api/users', json={}).status_code, 403)
        self.assertEqual(self.post(browser, 'wrong', '/api/auth/logout', {}).status_code, 403)
        self.assertEqual(browser.get('/api/state').status_code, 200)

    def test_favicon_and_anonymous_polls_preserve_login_csrf(self):
        browser = self.op.app.test_client()
        token = self.form_token(browser)
        self.assertEqual(browser.get('/favicon.ico').status_code, 404)
        self.assertEqual(browser.get('/api/state').status_code, 401)
        response = browser.post('/login', data={'username':'admin','password':'admin','csrf':token})
        self.assertEqual(response.status_code, 302)
        self.assertEqual(browser.get('/api/auth/me').status_code, 200)

    def test_expired_session_can_sign_in_again_with_browser_subrequests(self):
        browser, _ = self.login()
        self.op.query("UPDATE dashboard_sessions SET expires=now()-interval '1 second'")
        token = self.form_token(browser)
        self.assertEqual(browser.get('/favicon.ico').status_code, 404)
        self.assertEqual(browser.get('/api/state').status_code, 401)
        response = browser.post('/login', data={'username':'admin','password':'admin','csrf':token})
        self.assertEqual(response.status_code, 302)
        self.assertEqual(browser.get('/api/auth/me').status_code, 200)

    def test_login_failure_throttling_is_generic(self):
        browser = self.op.app.test_client()
        token = self.form_token(browser)
        for _ in range(5):
            response = browser.post('/login', data={'username': 'admin', 'password': 'incorrect', 'csrf': token})
            self.assertEqual(response.status_code, 401)
            self.assertNotIn(b'not found', response.data)
        self.assertEqual(browser.post('/login', data={'username': 'admin', 'password': 'admin', 'csrf': token}).status_code, 429)
        self.assertEqual(self.op.query('SELECT count(*) AS n FROM dashboard_sessions', one=True)['n'], 0)

    def test_unknown_username_is_also_throttled(self):
        browser = self.op.app.test_client()
        token = self.form_token(browser)
        for _ in range(5):
            self.assertEqual(browser.post('/login', data={'username': 'nobody', 'password': 'incorrect', 'csrf': token}).status_code, 401)
        self.assertEqual(browser.post('/login', data={'username': 'nobody', 'password': 'incorrect', 'csrf': token}).status_code, 429)

    def test_password_reset_during_login_cannot_issue_stale_session(self):
        browser = self.op.app.test_client()
        token = self.form_token(browser)
        def reset_during_check(hashed, password):
            result = check_password_hash(hashed, password)
            self.op.query('UPDATE dashboard_users SET password_hash=%s WHERE username=%s', (self.hashes['viewer'], 'admin'))
            return result
        with patch('auth.check_password_hash', side_effect=reset_during_check):
            response = browser.post('/login', data={'username':'admin','password':'admin','csrf':token})
        self.assertEqual(response.status_code, 401)
        self.assertEqual(self.op.query('SELECT count(*) AS n FROM dashboard_sessions', one=True)['n'], 0)

    def test_viewer_cannot_mutate_or_view_credentials_users_audit(self):
        browser, token = self.login('viewer')
        self.assertEqual(browser.get('/api/state').json['audit'], [])
        self.assertEqual(browser.get('/api/users').status_code, 403)
        incident = self.incident()
        for path, data in [('/api/assets', {'role': 'admin'}), ('/api/import', {'text': ''}), ('/api/demo', {}),
                           ('/api/lab/run', {'scenario': 'scan'}), ('/api/lab/credentials', {}),
                           (f'/api/incidents/{incident}/action', {'action': 'acknowledged', 'note': 'test'}),
                           ('/api/users', {'username': 'rogue', 'password': 'test-Password-42!', 'role': 'admin'})]:
            self.assertEqual(self.post(browser, token, path, data).status_code, 403, path)

    def test_new_registered_routes_deny_by_default(self):
        browser, _ = self.login()
        self.assertEqual(browser.get('/api/unmapped-test').status_code, 403)

    def test_analyst_imports_reviews_and_requests_but_cannot_approve(self):
        browser, token = self.login('analyst')
        self.assertEqual(self.post(browser, token, '/api/import', {'text': ''}).status_code, 200)
        incident = self.incident()
        self.assertEqual(self.post(browser, token, f'/api/incidents/{incident}/action', {'action': 'acknowledged', 'note': 'reviewed'}).status_code, 200)
        self.assertEqual(self.post(browser, token, f'/api/incidents/{incident}/action', {'action': 'approval-requested', 'note': 'request'}).status_code, 200)
        self.assertEqual(self.post(browser, token, f'/api/incidents/{incident}/action', {'action': 'approved-simulation', 'note': 'not allowed'}).status_code, 403)
        audit = self.op.query("SELECT detail FROM audit WHERE action='approval-requested' ORDER BY id DESC LIMIT 1", one=True)['detail']
        self.assertEqual((audit['actor'], audit['actor_role'], audit['enforcement']), ('analyst', 'analyst', 'none'))

    def test_independent_approver_and_duplicate_decision(self):
        analyst, a_token = self.login('analyst')
        approver, p_token = self.login('approver')
        incident = self.incident()
        self.assertEqual(self.post(analyst, a_token, f'/api/incidents/{incident}/action', {'action': 'approval-requested', 'note': 'request'}).status_code, 200)
        self.assertEqual(self.post(approver, p_token, f'/api/incidents/{incident}/action', {'action': 'approved-simulation', 'note': 'independent review'}).status_code, 200)
        self.assertEqual(self.post(approver, p_token, f'/api/incidents/{incident}/action', {'action': 'approved-simulation', 'note': 'duplicate'}).status_code, 409)
        self.assertEqual(self.post(approver, p_token, '/api/assets', {}).status_code, 403)

    def test_admin_cannot_approve_own_request(self):
        browser, token = self.login()
        incident = self.incident()
        self.assertEqual(self.post(browser, token, f'/api/incidents/{incident}/action', {'action': 'approval-requested', 'note': 'request'}).status_code, 200)
        for action in ['approved-simulation', 'rejected']:
            self.assertEqual(self.post(browser, token, f'/api/incidents/{incident}/action', {'action': action, 'note': 'self review'}).status_code, 403)

    def test_protected_and_legacy_requests_cannot_be_approved(self):
        browser, token = self.login()
        for tier, source in [('A', 'C'), ('Unknown', 'C'), ('B', 'A')]:
            incident = self.incident(tier, source)
            self.assertEqual(self.post(browser, token, f'/api/incidents/{incident}/action', {'action': 'approval-requested', 'note': 'unsafe'}).status_code, 400)
        legacy = self.incident(status='approval-requested')
        self.assertEqual(self.post(browser, token, f'/api/incidents/{legacy}/action', {'action': 'approved-simulation', 'note': 'no requester'}).status_code, 409)

    def test_logout_invalidates_replayed_signed_cookie(self):
        browser, token = self.login()
        saved = browser.get_cookie('idps_session').value
        self.assertEqual(self.post(browser, token, '/api/auth/logout', {}).status_code, 200)
        replay = self.op.app.test_client()
        replay.set_cookie('idps_session', saved)
        self.assertEqual(replay.get('/api/state').status_code, 401)

    def test_idle_and_absolute_expiry(self):
        browser, _ = self.login()
        self.op.query("UPDATE dashboard_sessions SET last_seen=now()-interval '31 minutes'")
        self.assertEqual(browser.get('/api/state').status_code, 401)
        browser, _ = self.login()
        self.op.query("UPDATE dashboard_sessions SET expires=now()-interval '1 second'")
        self.assertEqual(browser.get('/api/state').status_code, 401)

    def test_user_creation_hashes_password_and_hides_hashes(self):
        browser, token = self.login()
        response = self.post(browser, token, '/api/users', {'username': 'new-user', 'password': 'new-Password-42!', 'role': 'viewer'})
        self.assertEqual(response.status_code, 201)
        hashed = self.op.query('SELECT password_hash FROM dashboard_users WHERE username=%s', ('new-user',), True)['password_hash']
        self.assertTrue(hashed.startswith('scrypt:'))
        self.assertTrue(check_password_hash(hashed, 'new-Password-42!'))
        self.assertNotIn(b'password_hash', browser.get('/api/users').data)
        self.assertEqual(self.post(browser, token, '/api/users', {'username': 'new-user', 'password': 'new-Password-42!', 'role': 'viewer'}).status_code, 409)

    def test_role_change_and_disable_revoke_existing_sessions(self):
        admin, token = self.login()
        viewer, _ = self.login('viewer')
        self.assertEqual(self.post(admin, token, f'/api/users/{self.users["viewer"]}', {'role': 'analyst'}).status_code, 200)
        self.assertEqual(viewer.get('/api/state').status_code, 401)
        viewer, _ = self.login('viewer')
        self.assertEqual(viewer.get('/api/auth/me').json['user']['role'], 'analyst')
        self.assertEqual(self.post(admin, token, f'/api/users/{self.users["viewer"]}', {'active': False}).status_code, 200)
        self.assertEqual(viewer.get('/api/state').status_code, 401)
        attempt = self.op.app.test_client()
        csrf = self.form_token(attempt)
        self.assertEqual(attempt.post('/login', data={'username': 'viewer', 'password': 'test-Password-42!', 'csrf': csrf}).status_code, 401)

    def test_last_administrator_is_protected(self):
        browser, token = self.login()
        for change in [{'active': False}, {'role': 'viewer'}]:
            self.assertEqual(self.post(browser, token, f'/api/users/{self.users["admin"]}', change).status_code, 409)

    def test_password_change_revokes_all_sessions_and_checks_current_password(self):
        browser, token = self.login('analyst')
        other, _ = self.login('analyst')
        self.assertEqual(self.post(browser, token, '/api/auth/password', {'current_password': 'incorrect', 'new_password': 'changed-Password-42!'}).status_code, 403)
        self.assertEqual(self.post(browser, token, '/api/auth/password', {'current_password': 'test-Password-42!', 'new_password': 'changed-Password-42!'}).status_code, 200)
        self.assertEqual(other.get('/api/state').status_code, 401)
        self.login('analyst', 'changed-Password-42!')

    def test_bad_json_and_http_errors_keep_correct_status(self):
        browser, token = self.login()
        self.assertEqual(browser.post('/api/users', data='[', content_type='application/json', headers={'X-CSRF-Token': token}).status_code, 400)
        self.assertEqual(self.post(browser, token, '/api/users', []).status_code, 400)
        self.assertEqual(browser.get('/missing-page').status_code, 404)
        self.assertEqual(browser.get('/api/state').headers['Cache-Control'], 'no-store')
        self.assertEqual(browser.get('/api/state').headers['X-Frame-Options'], 'DENY')


if __name__ == '__main__':
    unittest.main()
