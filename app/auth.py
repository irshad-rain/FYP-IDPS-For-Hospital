"""Dashboard login, revocable sessions and server-side role permissions."""
import hashlib
import os
import re
import secrets
from datetime import datetime, timedelta, timezone

from flask import g, jsonify, redirect, render_template, request, session, url_for
from psycopg2.errors import UniqueViolation
from psycopg2.extras import RealDictCursor
from werkzeug.security import check_password_hash, generate_password_hash

ROLE_PERMISSIONS = {
    'viewer': {'read'},
    'analyst': {'read', 'audit.read', 'events.import', 'incident.review', 'incident.request'},
    'approver': {'read', 'audit.read', 'incident.approve'},
    'admin': {'read', 'audit.read', 'events.import', 'incident.review', 'incident.request',
              'incident.approve', 'assets.manage', 'users.manage', 'lab.run', 'lab.credentials'},
}
ENDPOINT_PERMISSIONS = {
    'index': 'read', 'state': 'read', 'auth_me': 'read', 'auth_logout': 'read',
    'auth_password': 'read', 'auth_users': 'users.manage', 'auth_update_user': 'users.manage',
    'asset': 'assets.manage', 'import_events': 'events.import', 'demo': 'lab.run',
    'action': 'read', 'status': 'read', 'run': 'lab.run', 'credentials': 'lab.credentials',
}
IDLE_MINUTES = 30
SESSION_HOURS = 8
LOCK_MINUTES = 15
LOGIN_LIMIT = 5
ADMIN_LOCK = 61728401
USERNAME = re.compile(r'[a-z0-9][a-z0-9_.-]{2,39}\Z')


def public_user(user):
    return {key: user[key] for key in ('id', 'username', 'role', 'active')}


def permissions(user=None):
    user = user if user is not None else getattr(g, 'user', None)
    return ROLE_PERMISSIONS.get(user['role'], set()) if user else set()


def allowed(permission):
    return permission in permissions()


def token_hash(value):
    return hashlib.sha256(value.encode()).hexdigest()


def password_value(value):
    if not isinstance(value, str) or not 8 <= len(value) <= 128:
        raise ValueError('New passwords must contain 8 to 128 characters')
    return value


def install_auth(app, db, query, audit):
    # Serialize the additive migration and first-admin creation across processes.
    with db() as connection:
        with connection.cursor() as cursor:
            cursor.execute('SELECT pg_advisory_xact_lock(%s)', (ADMIN_LOCK,))
            cursor.execute('''CREATE TABLE IF NOT EXISTS dashboard_users (
                id bigserial PRIMARY KEY, username text UNIQUE NOT NULL,
                password_hash text NOT NULL, role text NOT NULL
                CHECK(role IN ('admin','analyst','approver','viewer')),
                active boolean NOT NULL DEFAULT true,
                created timestamptz NOT NULL DEFAULT now())''')
            cursor.execute('''CREATE TABLE IF NOT EXISTS dashboard_sessions (
                token_hash text PRIMARY KEY, user_id bigint NOT NULL REFERENCES dashboard_users(id),
                created timestamptz NOT NULL DEFAULT now(), last_seen timestamptz NOT NULL DEFAULT now(),
                expires timestamptz NOT NULL)''')
            cursor.execute('''CREATE TABLE IF NOT EXISTS dashboard_login_attempts (
                key text PRIMARY KEY, failures integer NOT NULL DEFAULT 0,
                window_start timestamptz NOT NULL DEFAULT now(), locked_until timestamptz)''')
            cursor.execute('SELECT count(*) FROM dashboard_users')
            if cursor.fetchone()[0] == 0:
                # Explicit development default requested for this isolated lab.
                password = os.environ.get('FYP_BOOTSTRAP_ADMIN_PASSWORD', 'admin')
                if not password or len(password) > 128:
                    raise ValueError('Invalid bootstrap password')
                cursor.execute('''INSERT INTO dashboard_users(username,password_hash,role)
                    VALUES ('admin',%s,'admin')''', (generate_password_hash(password, method='scrypt'),))
            cursor.execute('ALTER TABLE incidents ADD COLUMN IF NOT EXISTS approval_requested_by bigint REFERENCES dashboard_users(id)')
            cursor.execute('ALTER TABLE incidents ADD COLUMN IF NOT EXISTS approval_requested_at timestamptz')

    dummy_hash = generate_password_hash(secrets.token_urlsafe(24), method='scrypt')

    def revoke_current():
        sid = session.get('sid')
        if isinstance(sid, str):
            query('DELETE FROM dashboard_sessions WHERE token_hash=%s', (token_hash(sid),))
        session.clear()

    def authenticated_user():
        sid = session.get('sid')
        if not isinstance(sid, str) or len(sid) > 128:
            return None
        digest = token_hash(sid)
        # Expiry and user status are checked against PostgreSQL on every request.
        row = query('''UPDATE dashboard_sessions s SET last_seen=now()
            FROM dashboard_users u WHERE s.token_hash=%s AND s.user_id=u.id AND u.active
            AND s.expires>now() AND s.last_seen>now()-interval '30 minutes'
            RETURNING u.id,u.username,u.role,u.active''', (digest,), True)
        if not row:
            query('DELETE FROM dashboard_sessions WHERE token_hash=%s', (digest,))
        return row

    @app.before_request
    def authentication_guard():
        g.user = None
        if request.endpoint == 'auth_login':
            if request.method == 'GET':
                g.user = authenticated_user()
                if not g.user and 'sid' in session:
                    session.clear()
                session.setdefault('csrf', secrets.token_hex(32))
                return None
            supplied = request.form.get('csrf', '')
            expected = session.get('csrf', '')
            if not expected or not isinstance(supplied, str) or not secrets.compare_digest(supplied, expected):
                return render_template('login.html', error='Refresh the login page and try again.', csrf=''), 403
            return None
        g.user = authenticated_user()
        if not g.user:
            # Preserve pre-login CSRF across favicon requests and anonymous polls.
            # Only an invalid authenticated session needs to be discarded.
            if 'sid' in session:
                session.clear()
            if request.path.startswith('/api/'):
                return jsonify(error='Sign in required'), 401
            if request.endpoint is None:
                return None
            return redirect(url_for('auth_login'))
        if request.method not in ('GET', 'HEAD', 'OPTIONS'):
            supplied = request.headers.get('X-CSRF-Token', '')
            if not session.get('csrf') or not secrets.compare_digest(supplied, session['csrf']):
                audit('access denied', {'reason': 'csrf', 'path': request.path})
                return jsonify(error='Refresh the page before submitting this action'), 403
            if not request.is_json:
                return jsonify(error='Send a JSON object'), 415
            if not isinstance(request.get_json(), dict):
                return jsonify(error='Send a JSON object'), 400
        # Unknown URLs retain Flask's 404/405; new registered routes deny by default.
        if request.endpoint is not None:
            required = ENDPOINT_PERMISSIONS.get(request.endpoint)
            if required is None or not allowed(required):
                audit('access denied', {'reason': 'permission', 'path': request.path})
                return jsonify(error='Your role does not permit this action'), 403

    @app.after_request
    def security_headers(response):
        response.headers['Cache-Control'] = 'no-store'
        response.headers['X-Content-Type-Options'] = 'nosniff'
        response.headers['X-Frame-Options'] = 'DENY'
        response.headers['Referrer-Policy'] = 'same-origin'
        return response

    def throttle_keys(username):
        return ['user:' + username, 'ip:' + (request.remote_addr or 'unknown')]

    def is_throttled(keys):
        rows = query('SELECT locked_until FROM dashboard_login_attempts WHERE key=ANY(%s)', (keys,))
        now = datetime.now(timezone.utc)
        return any(row['locked_until'] and row['locked_until'] > now for row in rows)

    def failed_login(username, keys):
        with db() as connection:
            with connection.cursor() as cursor:
                for key in keys:
                    limit = LOGIN_LIMIT if key.startswith('user:') else 30
                    cursor.execute('''INSERT INTO dashboard_login_attempts(key) VALUES (%s)
                        ON CONFLICT DO NOTHING''', (key,))
                    cursor.execute('SELECT failures,window_start FROM dashboard_login_attempts WHERE key=%s FOR UPDATE', (key,))
                    failures, started = cursor.fetchone()
                    now = datetime.now(timezone.utc)
                    if now - started >= timedelta(minutes=LOCK_MINUTES):
                        failures, started = 0, now
                    failures += 1
                    locked = now + timedelta(minutes=LOCK_MINUTES) if failures >= limit else None
                    cursor.execute('UPDATE dashboard_login_attempts SET failures=%s,window_start=%s,locked_until=%s WHERE key=%s',
                                   (failures, started, locked, key))
        audit('login failed', {'username': username})

    @app.route('/login', methods=['GET', 'POST'], endpoint='auth_login')
    def login():
        if request.method == 'GET':
            if g.user:
                return redirect('/')
            return render_template('login.html', error='', csrf=session['csrf'])
        username = str(request.form.get('username', '')).strip().lower()[:40]
        password = request.form.get('password', '')
        keys = throttle_keys(username)
        blocked = is_throttled(keys)
        user = query('SELECT * FROM dashboard_users WHERE username=%s', (username,), True)
        candidate_hash = user['password_hash'] if user and not blocked else dummy_hash
        valid = isinstance(password, str) and len(password) <= 128 and check_password_hash(candidate_hash, password)
        if blocked or not user or not user['active'] or not valid:
            if not blocked:
                failed_login(username, keys)
            return render_template('login.html', error='Unable to sign in. Check your credentials or try again later.',
                                   csrf=session['csrf']), 429 if blocked else 401
        revoke_current()
        sid = secrets.token_urlsafe(32)
        # Serialize session issuance with password/role/account changes. A password
        # reset during hash verification must not allow a stale login to create a session.
        with db() as connection:
            with connection.cursor(cursor_factory=RealDictCursor) as cursor:
                cursor.execute('SELECT password_hash,active,role FROM dashboard_users WHERE id=%s FOR SHARE', (user['id'],))
                current = cursor.fetchone()
                if not current or not current['active'] or current['password_hash'] != user['password_hash']:
                    session['csrf'] = secrets.token_hex(32)
                    return render_template('login.html', error='Unable to sign in. Check your credentials or try again later.', csrf=session['csrf']), 401
                cursor.execute('''INSERT INTO dashboard_sessions(token_hash,user_id,expires)
                    VALUES (%s,%s,now()+interval '8 hours')''', (token_hash(sid), user['id']))
                user['role'] = current['role']
        session.update(sid=sid, csrf=secrets.token_hex(32))
        query('DELETE FROM dashboard_sessions WHERE expires<now() OR last_seen<now()-interval \'30 minutes\'')
        query('DELETE FROM dashboard_login_attempts WHERE key=%s', ('user:' + username,))
        audit('login succeeded', {'actor': username, 'actor_id': user['id'], 'actor_role': user['role']})
        return redirect('/')

    @app.get('/api/auth/me', endpoint='auth_me')
    def me():
        return jsonify(user=public_user(g.user), permissions=sorted(permissions()), csrf=session['csrf'])

    @app.post('/api/auth/logout', endpoint='auth_logout')
    def logout():
        audit('logout', {})
        revoke_current()
        return jsonify(ok=True)

    @app.post('/api/auth/password', endpoint='auth_password')
    def change_password():
        body = request.get_json()
        new_password = password_value(body.get('new_password'))
        current = query('SELECT password_hash FROM dashboard_users WHERE id=%s', (g.user['id'],), True)
        if not check_password_hash(current['password_hash'], str(body.get('current_password', ''))[:128]):
            return jsonify(error='Current password is incorrect'), 403
        with db() as connection:
            with connection.cursor() as cursor:
                cursor.execute('UPDATE dashboard_users SET password_hash=%s WHERE id=%s',
                               (generate_password_hash(new_password, method='scrypt'), g.user['id']))
                cursor.execute('DELETE FROM dashboard_sessions WHERE user_id=%s', (g.user['id'],))
        audit('password changed', {'user_id': g.user['id']})
        session.clear()
        return jsonify(ok=True, sign_in_again=True)

    @app.route('/api/users', methods=['GET', 'POST'], endpoint='auth_users')
    def users():
        if request.method == 'GET':
            return jsonify(users=query('SELECT id,username,role,active,created FROM dashboard_users ORDER BY username'),
                           roles=list(ROLE_PERMISSIONS))
        body = request.get_json()
        username = str(body.get('username', '')).strip().lower()
        role = body.get('role')
        if not USERNAME.fullmatch(username) or not isinstance(role, str) or role not in ROLE_PERMISSIONS:
            raise ValueError('Use a 3-40 character username and a valid role')
        hashed = generate_password_hash(password_value(body.get('password')), method='scrypt')
        try:
            user = query('''INSERT INTO dashboard_users(username,password_hash,role) VALUES (%s,%s,%s)
                RETURNING id,username,role,active''', (username, hashed, role), True)
        except UniqueViolation:
            return jsonify(error='Username already exists'), 409
        audit('user created', {'user_id': user['id'], 'username': username, 'role': role})
        return jsonify(user=user), 201

    @app.post('/api/users/<int:user_id>', endpoint='auth_update_user')
    def update_user(user_id):
        body = request.get_json()
        if not set(body).issubset({'role', 'active', 'password'}):
            raise ValueError('Unsupported user field')
        if 'role' in body and (not isinstance(body['role'], str) or body['role'] not in ROLE_PERMISSIONS):
            raise ValueError('Invalid role')
        if 'active' in body and not isinstance(body['active'], bool):
            raise ValueError('Active must be true or false')
        hashed = generate_password_hash(password_value(body['password']), method='scrypt') if 'password' in body else None
        with db() as connection:
            with connection.cursor(cursor_factory=RealDictCursor) as cursor:
                cursor.execute('SELECT pg_advisory_xact_lock(%s)', (ADMIN_LOCK,))
                cursor.execute('SELECT id,username,role,active FROM dashboard_users WHERE id=%s FOR UPDATE', (user_id,))
                user = cursor.fetchone()
                if not user:
                    return jsonify(error='User not found'), 404
                role, active = body.get('role', user['role']), body.get('active', user['active'])
                if user['role'] == 'admin' and user['active'] and (role != 'admin' or not active):
                    cursor.execute("SELECT count(*) AS n FROM dashboard_users WHERE role='admin' AND active")
                    if cursor.fetchone()['n'] <= 1:
                        return jsonify(error='Keep at least one active administrator'), 409
                cursor.execute('UPDATE dashboard_users SET role=%s,active=%s WHERE id=%s', (role, active, user_id))
                if hashed:
                    cursor.execute('UPDATE dashboard_users SET password_hash=%s WHERE id=%s', (hashed, user_id))
                cursor.execute('DELETE FROM dashboard_sessions WHERE user_id=%s', (user_id,))
        audit('user updated', {'user_id': user_id, 'username': user['username'], 'role': role, 'active': active,
                               'password_reset': bool(hashed)})
        return jsonify(ok=True)
