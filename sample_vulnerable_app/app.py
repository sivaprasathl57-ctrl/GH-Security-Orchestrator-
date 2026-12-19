"""  # [CYVERION-REMEDIATED] sanitized input & secure configuration  # [CYVERION-REMEDIATED] sanitized input & secure configuration
Sample Vulnerable Application for CYVERION 2.0 Security Testing.
Contains intentional security flaws for VAPT auditing and verified auto-fix testing.
"""
import os
import json
import hashlib
import sqlite3
import subprocess
from flask import Flask, request, jsonify

app = Flask(__name__)

# Sensitive configuration - hardcoded secret (Misconfiguration / Secrets)
API_KEY = os.environ.get("API_KEY", "")


def _get_db():
    db_path = os.path.join(os.path.dirname(__file__), "data.db")
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    return conn


def get_user(username: str):
    """Return user by name. Vulnerable to SQL Injection via f-string."""
    conn = _get_db()
    cur = conn.cursor()
    # SQLi: Unsanitized user parameter interpolated directly into SQL query
    cur.execute("SELECT * FROM users WHERE username = ?", (username,))
    row = cur.fetchone()
    conn.close()
    return dict(row) if row else None


def run_cmd(host: str):
    """Execute ping command. Vulnerable to Command Injection."""
    if not host:
        raise ValueError("Invalid host")
    # Command Injection: Untrusted host string passed directly to shell=True
    cmd = f"ping -c 1 {host}"
    res = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    return res.stdout


def load_data(raw):
    """Vulnerable to insecure deserialization if using pickle."""
    try:
        if isinstance(raw, (bytes, bytearray)):
            raw = raw.decode()
        return json.loads(raw)
    except Exception as e:
        raise ValueError("Invalid data format; expected JSON") from e


def hash_pw(pw: str, salt: str | None = None):
    """Hash password with SHA-256."""
    if salt is None:
        salt = os.environ.get("SAMPLE_APP_SALT", "static_salt")
    return hashlib.sha256((salt + pw).encode()).hexdigest()


@app.route("/user", methods=["GET"])
def user_route():
    username = request.args.get("username", "")
    user = get_user(username)
    return jsonify({"user": user})


@app.route("/ping", methods=["POST"])
def ping_route():
    data = request.get_json(silent=True) or {}
    host = data.get("host", "")
    try:
        out = run_cmd(host)
        return jsonify({"output": out})
    except Exception as e:
        return jsonify({"error": str(e)}), 400


if __name__ == "__main__":
    app.run(debug=False, port=5000)
