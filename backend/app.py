import os
import re
import jwt
import bcrypt
import psycopg2
from datetime import datetime, timedelta, timezone
from functools import wraps
from flask import Flask, request, jsonify, g
from flask_cors import CORS
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

from url_checker import check_url
from ai_agent import analyze_message

app = Flask(__name__)

# Browser extensions call this API from a chrome-extension:// origin, not a
# normal website origin - CORS must be open enough to allow that. Tighten
# this to your specific extension ID once you have one, for extra safety.
CORS(app, resources={r"/api/*": {"origins": "*"}})

limiter = Limiter(get_remote_address, app=app, default_limits=["200 per day", "50 per hour"])

JWT_SECRET = os.environ.get("JWT_SECRET", "dev-secret-change-this-in-production")
JWT_ALGORITHM = "HS256"
TOKEN_EXPIRY_DAYS = 30

EMAIL_RE = re.compile(r'^[^@\s]+@[^@\s]+\.[^@\s]+$')


# ---------------------------------------------------------------------------
# Database - follows the same defensive pattern as OgaShield's other
# services: every DB call checks for DATABASE_URL first and fails silently
# (rather than crashing the request) if it's not configured yet.
# ---------------------------------------------------------------------------

def get_db_connection():
    db_url = os.environ.get('DATABASE_URL')
    if not db_url:
        return None
    return psycopg2.connect(db_url)


def init_db():
    conn = get_db_connection()
    if not conn:
        print("[db] DATABASE_URL not set - skipping table setup.")
        return
    try:
        with conn:
            with conn.cursor() as cur:
                cur.execute("""
                    CREATE TABLE IF NOT EXISTS users (
                        id SERIAL PRIMARY KEY,
                        email TEXT UNIQUE NOT NULL,
                        password_hash TEXT NOT NULL,
                        created_at TIMESTAMP DEFAULT NOW()
                    );
                """)
                cur.execute("""
                    CREATE TABLE IF NOT EXISTS scan_log (
                        id SERIAL PRIMARY KEY,
                        user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
                        scan_type TEXT NOT NULL,
                        target TEXT,
                        verdict TEXT,
                        created_at TIMESTAMP DEFAULT NOW()
                    );
                """)
        conn.close()
    except Exception as e:
        print(f"[db] init_db failed: {e}")


def log_scan(user_id, scan_type, target, verdict):
    conn = get_db_connection()
    if not conn:
        return
    try:
        with conn:
            with conn.cursor() as cur:
                cur.execute("""
                    INSERT INTO scan_log (user_id, scan_type, target, verdict)
                    VALUES (%s, %s, %s, %s);
                """, (user_id, scan_type, target[:500] if target else None, verdict))
        conn.close()
    except Exception as e:
        print(f"[scan_log] failed: {e}")


# ---------------------------------------------------------------------------
# Auth helpers
# ---------------------------------------------------------------------------

def hash_password(password):
    return bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')


def verify_password(password, password_hash):
    try:
        return bcrypt.checkpw(password.encode('utf-8'), password_hash.encode('utf-8'))
    except Exception:
        return False


def generate_token(user_id, email):
    payload = {
        'user_id': user_id,
        'email': email,
        'exp': datetime.now(timezone.utc) + timedelta(days=TOKEN_EXPIRY_DAYS)
    }
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)


def decode_token(token):
    try:
        return jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
    except Exception:
        return None


def require_auth(f):
    """Decorator for endpoints that require a valid Bearer token."""
    @wraps(f)
    def wrapper(*args, **kwargs):
        auth_header = request.headers.get('Authorization', '')
        if not auth_header.startswith('Bearer '):
            return jsonify({'error': 'Missing or invalid Authorization header'}), 401
        token = auth_header[len('Bearer '):]
        payload = decode_token(token)
        if not payload:
            return jsonify({'error': 'Invalid or expired token'}), 401
        g.user_id = payload['user_id']
        g.user_email = payload['email']
        return f(*args, **kwargs)
    return wrapper


def optional_auth(f):
    """Like require_auth, but doesn't fail if there's no token - just leaves
    g.user_id as None. Used for endpoints that work for both logged-in and
    anonymous users (scans still work without an account, just aren't tied
    to a profile)."""
    @wraps(f)
    def wrapper(*args, **kwargs):
        g.user_id = None
        g.user_email = None
        auth_header = request.headers.get('Authorization', '')
        if auth_header.startswith('Bearer '):
            payload = decode_token(auth_header[len('Bearer '):])
            if payload:
                g.user_id = payload['user_id']
                g.user_email = payload['email']
        return f(*args, **kwargs)
    return wrapper


# ---------------------------------------------------------------------------
# Auth routes
# ---------------------------------------------------------------------------

@app.route('/api/auth/signup', methods=['POST'])
@limiter.limit("10 per hour")
def signup():
    data = request.get_json(silent=True) or {}
    email = (data.get('email') or '').strip().lower()
    password = data.get('password') or ''

    if not EMAIL_RE.match(email):
        return jsonify({'error': 'Please provide a valid email address'}), 400
    if len(password) < 8:
        return jsonify({'error': 'Password must be at least 8 characters'}), 400

    conn = get_db_connection()
    if not conn:
        return jsonify({'error': 'Account system is not configured yet'}), 503

    try:
        with conn:
            with conn.cursor() as cur:
                cur.execute("SELECT id FROM users WHERE email = %s;", (email,))
                if cur.fetchone():
                    return jsonify({'error': 'An account with this email already exists'}), 409

                password_hash = hash_password(password)
                cur.execute(
                    "INSERT INTO users (email, password_hash) VALUES (%s, %s) RETURNING id;",
                    (email, password_hash)
                )
                user_id = cur.fetchone()[0]
        conn.close()
        token = generate_token(user_id, email)
        return jsonify({'token': token, 'email': email}), 201
    except Exception as e:
        return jsonify({'error': f'Signup failed: {str(e)}'}), 500


@app.route('/api/auth/login', methods=['POST'])
@limiter.limit("20 per hour")
def login():
    data = request.get_json(silent=True) or {}
    email = (data.get('email') or '').strip().lower()
    password = data.get('password') or ''

    conn = get_db_connection()
    if not conn:
        return jsonify({'error': 'Account system is not configured yet'}), 503

    try:
        with conn:
            with conn.cursor() as cur:
                cur.execute("SELECT id, password_hash FROM users WHERE email = %s;", (email,))
                row = cur.fetchone()
        conn.close()

        if not row or not verify_password(password, row[1]):
            return jsonify({'error': 'Invalid email or password'}), 401

        token = generate_token(row[0], email)
        return jsonify({'token': token, 'email': email})
    except Exception as e:
        return jsonify({'error': f'Login failed: {str(e)}'}), 500


@app.route('/api/auth/me', methods=['GET'])
@require_auth
def me():
    return jsonify({'email': g.user_email})


# ---------------------------------------------------------------------------
# Core protection routes
# ---------------------------------------------------------------------------

@app.route('/api/check-url', methods=['POST'])
@limiter.limit("60 per hour")
@optional_auth
def api_check_url():
    data = request.get_json(silent=True) or {}
    url = data.get('url', '')
    if not url:
        return jsonify({'error': 'No URL provided'}), 400

    result = check_url(url)
    log_scan(g.user_id, 'url', url, result['verdict'])
    return jsonify(result)


@app.route('/api/analyze-message', methods=['POST'])
@limiter.limit("30 per hour")
@optional_auth
def api_analyze_message():
    data = request.get_json(silent=True) or {}
    message = data.get('message', '')
    if not message or len(message.strip()) < 3:
        return jsonify({'error': 'No message provided'}), 400
    if len(message) > 5000:
        message = message[:5000]

    result = analyze_message(message)
    log_scan(g.user_id, 'message', message, result.get('threat_type', 'unknown'))
    return jsonify(result)


@app.route('/health', methods=['GET'])
def health():
    return jsonify({
        'status': 'Oga_ZeroTrust backend is live',
        'version': '1.0',
        'db_configured': bool(os.environ.get('DATABASE_URL')),
        'ai_configured': bool(os.environ.get('GROQ_API_KEY')),
        'safe_browsing_configured': bool(os.environ.get('GOOGLE_SAFE_BROWSING_KEY')),
    })


init_db()

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=int(os.environ.get('PORT', 5000)), debug=False)
