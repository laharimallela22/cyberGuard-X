from flask import Flask, render_template, request, redirect, url_for, session, jsonify
from werkzeug.security import generate_password_hash, check_password_hash
import sqlite3
import os
from datetime import datetime, timedelta
from functools import wraps

app = Flask(__name__)
app.secret_key = 'CyberGuardX_S3cur3_K3y_!@#2024_P3rm4n3nt'
app.config['PERMANENT_SESSION_LIFETIME'] = timedelta(days=1)
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'

DATABASE = 'cyberguard.db'
MAX_ATTEMPTS = 10
DEFAULT_USERNAME = 'security_admin'
DEFAULT_PASSWORD = 'X#7m$K2!'


def get_db():
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db()
    cursor = conn.cursor()

    cursor.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            failed_attempts INTEGER DEFAULT 0,
            locked INTEGER DEFAULT 0,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            last_login TIMESTAMP
        )
    ''')

    cursor.execute('''
        CREATE TABLE IF NOT EXISTS login_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            ip_address TEXT,
            browser TEXT,
            os TEXT,
            attempt_number INTEGER,
            status TEXT,
            timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')

    cursor.execute('''
        CREATE TABLE IF NOT EXISTS audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT,
            action TEXT,
            ip_address TEXT,
            status TEXT,
            timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')

    cursor.execute('''
        CREATE TABLE IF NOT EXISTS candidate_reports (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT,
            attempts_used INTEGER,
            risk_rating TEXT,
            security_score INTEGER,
            classification TEXT,
            login_time TIMESTAMP,
            ip_address TEXT
        )
    ''')

    # Create default user if not exists
    cursor.execute('SELECT * FROM users WHERE username = ?', (DEFAULT_USERNAME,))
    if not cursor.fetchone():
        password_hash = generate_password_hash(DEFAULT_PASSWORD)
        cursor.execute(
            'INSERT INTO users (username, password_hash) VALUES (?, ?)',
            (DEFAULT_USERNAME, password_hash)
        )

    conn.commit()
    conn.close()


def get_client_info():
    ip = request.remote_addr
    user_agent = request.headers.get('User-Agent', '')
    browser = 'Unknown'
    os_name = 'Unknown'

    if 'Edg' in user_agent:
        browser = 'Edge'
    elif 'Chrome' in user_agent:
        browser = 'Chrome'
    elif 'Firefox' in user_agent:
        browser = 'Firefox'
    elif 'Safari' in user_agent:
        browser = 'Safari'

    if 'Windows' in user_agent:
        os_name = 'Windows'
    elif 'Mac' in user_agent:
        os_name = 'macOS'
    elif 'Linux' in user_agent:
        os_name = 'Linux'
    elif 'Android' in user_agent:
        os_name = 'Android'

    return ip, browser, os_name


def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'logged_in' not in session:
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated_function


def calculate_risk_rating(attempts):
    if attempts <= 3:
        return 'LOW'
    elif attempts <= 6:
        return 'MEDIUM'
    else:
        return 'HIGH'


def calculate_security_score(attempts):
    return max(0, 100 - attempts * 7)


def calculate_classification(score):
    if score >= 90:
        return 'Elite Defender'
    elif score >= 75:
        return 'Advanced Security Analyst'
    elif score >= 60:
        return 'Intermediate Analyst'
    else:
        return 'Needs Improvement'


@app.route('/')
def index():
    return redirect(url_for('login'))


@app.route('/login', methods=['GET'])
def login():
    if 'logged_in' in session:
        return redirect(url_for('dashboard'))
    return render_template('login.html')


@app.route('/api/login', methods=['POST'])
def api_login():
    data = request.get_json()
    username = data.get('username', '').strip()
    password = data.get('password', '')
    ip, browser, os_name = get_client_info()

    # Session-based attempt tracking
    if 'failed_attempts' not in session:
        session['failed_attempts'] = 0
    if 'session_locked' not in session:
        session['session_locked'] = False

    # Check if session is already locked
    if session.get('session_locked'):
        conn = get_db()
        cursor = conn.cursor()
        cursor.execute(
            'INSERT INTO login_logs (username, ip_address, browser, os, attempt_number, status) VALUES (?, ?, ?, ?, ?, ?)',
            (username, ip, browser, os_name, session['failed_attempts'], 'SESSION_LOCKED')
        )
        cursor.execute(
            'INSERT INTO audit_logs (username, action, ip_address, status) VALUES (?, ?, ?, ?)',
            (username, 'LOGIN_ATTEMPT_LOCKED', ip, 'BLOCKED')
        )
        conn.commit()
        conn.close()
        return jsonify({
            'success': False,
            'locked': True,
            'message': 'Interview attempt failed. Better luck next time — keep learning and come back stronger!'
        })

    # Validate user credentials
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute('SELECT * FROM users WHERE username = ?', (username,))
    user = cursor.fetchone()

    if not user:
        # Increment session attempts even for wrong username
        session['failed_attempts'] = session.get('failed_attempts', 0) + 1
        new_attempts = session['failed_attempts']

        if new_attempts >= MAX_ATTEMPTS:
            session['session_locked'] = True

        cursor.execute(
            'INSERT INTO login_logs (username, ip_address, browser, os, attempt_number, status) VALUES (?, ?, ?, ?, ?, ?)',
            (username, ip, browser, os_name, new_attempts, 'FAILED_INVALID_USER')
        )
        cursor.execute(
            'INSERT INTO audit_logs (username, action, ip_address, status) VALUES (?, ?, ?, ?)',
            (username, 'LOGIN_FAILED', ip, 'INVALID_USER')
        )
        conn.commit()
        conn.close()

        if session.get('session_locked'):
            return jsonify({
                'success': False,
                'locked': True,
                'message': 'Interview attempt failed. Better luck next time — keep learning and come back stronger!'
            })

        threat_level = 'LOW' if new_attempts <= 3 else ('MEDIUM' if new_attempts <= 6 else 'CRITICAL')

        return jsonify({
            'success': False,
            'message': 'Invalid credentials detected. Authentication attempt recorded.',
            'attempts_remaining': MAX_ATTEMPTS - new_attempts,
            'attempt_number': new_attempts,
            'threat_level': threat_level
        })

    # Check password
    if check_password_hash(user['password_hash'], password):
        # Successful login
        attempts_used = session.get('failed_attempts', 0)
        risk_rating = calculate_risk_rating(attempts_used)
        security_score = calculate_security_score(attempts_used)
        classification = calculate_classification(security_score)

        # Log success
        cursor.execute(
            'INSERT INTO login_logs (username, ip_address, browser, os, attempt_number, status) VALUES (?, ?, ?, ?, ?, ?)',
            (username, ip, browser, os_name, attempts_used, 'SUCCESS')
        )
        cursor.execute(
            'INSERT INTO audit_logs (username, action, ip_address, status) VALUES (?, ?, ?, ?)',
            (username, 'LOGIN_SUCCESS', ip, 'GRANTED')
        )
        cursor.execute(
            'UPDATE users SET last_login = ? WHERE username = ?',
            (datetime.now().isoformat(), username)
        )
        cursor.execute(
            'INSERT INTO candidate_reports (username, attempts_used, risk_rating, security_score, classification, login_time, ip_address) VALUES (?, ?, ?, ?, ?, ?, ?)',
            (username, attempts_used, risk_rating, security_score, classification, datetime.now().isoformat(), ip)
        )

        conn.commit()
        conn.close()

        # Set session as logged in
        session.permanent = True
        session['logged_in'] = True
        session['username'] = username
        session['login_time'] = datetime.now().isoformat()
        session['ip'] = ip
        session['browser'] = browser
        session['os'] = os_name
        session['attempts_used'] = attempts_used
        session['risk_rating'] = risk_rating
        session['security_score'] = security_score
        session['classification'] = classification

        return jsonify({
            'success': True,
            'message': 'Authentication successful. Welcome to CyberGuard X.',
            'redirect': url_for('dashboard')
        })
    else:
        # Failed login - increment session attempts
        session['failed_attempts'] = session.get('failed_attempts', 0) + 1
        new_attempts = session['failed_attempts']

        locked = new_attempts >= MAX_ATTEMPTS
        if locked:
            session['session_locked'] = True

        # Determine threat level
        if new_attempts <= 3:
            threat_level = 'LOW'
        elif new_attempts <= 6:
            threat_level = 'MEDIUM'
        elif new_attempts <= 9:
            threat_level = 'CRITICAL'
        else:
            threat_level = 'LOCKDOWN'

        status = 'SESSION_LOCKED' if locked else 'FAILED'

        cursor.execute(
            'INSERT INTO login_logs (username, ip_address, browser, os, attempt_number, status) VALUES (?, ?, ?, ?, ?, ?)',
            (username, ip, browser, os_name, new_attempts, status)
        )
        cursor.execute(
            'INSERT INTO audit_logs (username, action, ip_address, status) VALUES (?, ?, ?, ?)',
            (username, 'LOGIN_FAILED', ip, status)
        )

        conn.commit()
        conn.close()

        if locked:
            return jsonify({
                'success': False,
                'locked': True,
                'message': 'Interview attempt failed. Better luck next time — keep learning and come back stronger!'
            })

        return jsonify({
            'success': False,
            'message': 'Invalid credentials detected. Authentication attempt recorded.',
            'attempts_remaining': MAX_ATTEMPTS - new_attempts,
            'attempt_number': new_attempts,
            'threat_level': threat_level
        })


@app.route('/api/status', methods=['GET'])
def api_status():
    """Get current session-based attempt status"""
    failed = session.get('failed_attempts', 0)
    locked = session.get('session_locked', False)
    return jsonify({
        'failed_attempts': failed,
        'locked': locked,
        'attempts_remaining': MAX_ATTEMPTS - failed
    })


@app.route('/dashboard')
@login_required
def dashboard():
    return render_template('dashboard.html',
                           username=session.get('username'),
                           login_time=session.get('login_time'),
                           ip=session.get('ip'),
                           browser=session.get('browser'),
                           os_name=session.get('os'),
                           attempts_used=session.get('attempts_used'),
                           risk_rating=session.get('risk_rating'),
                           security_score=session.get('security_score'),
                           classification=session.get('classification'))


@app.route('/lockdown')
def lockdown():
    return render_template('lockdown.html')


@app.route('/api/audit-logs')
@login_required
def get_audit_logs():
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute('SELECT * FROM audit_logs ORDER BY timestamp DESC LIMIT 20')
    logs = [dict(row) for row in cursor.fetchall()]
    conn.close()
    return jsonify(logs)


@app.route('/logout', methods=['POST'])
def logout():
    username = session.get('username')
    if username:
        ip, _, _ = get_client_info()
        conn = get_db()
        cursor = conn.cursor()
        cursor.execute(
            'INSERT INTO audit_logs (username, action, ip_address, status) VALUES (?, ?, ?, ?)',
            (username, 'LOGOUT', ip, 'SUCCESS')
        )
        conn.commit()
        conn.close()
    # Clear login state but preserve attempt counter
    failed = session.get('failed_attempts', 0)
    locked = session.get('session_locked', False)
    session.clear()
    session['failed_attempts'] = failed
    session['session_locked'] = locked
    return jsonify({'success': True, 'redirect': url_for('login')})


if __name__ == '__main__':
    init_db()
    app.run(host='0.0.0.0', port=5000, debug=True)
