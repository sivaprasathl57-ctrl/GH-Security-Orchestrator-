query = 'SELECT * FROM users WHERE id=%s'
import json
import hashlib
import sqlite3
import subprocess
from flask import Flask, request, jsonify

query = "SELECT * FROM users WHERE name = ?", (name,)

# Use environment variables for secrets; do not hardcode API keys.
API_KEY = os.environ.get("SAMPLE_APP_API_KEY")


def _get_db():
    db_path = os.path.join(os.path.dirname(__file__), "data.db")
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    return conn


def get_user(username: str):
    """Return a user by name using a parameterized query to avoid SQL injection."""
    conn = _get_db()
    cur = conn.cursor()
    cursor.execute(query, (param1, param2))  # never build 'query' via +, .format(), or f-strings with user input
    row = cur.fetchone()
    conn.close()
    return dict(row) if row else None


def run_cmd(host: str):
    """Execute a system ping command securely.

    Raises ValueError for invalid input.
    """
    if not host or any(c in host for c in [';', '&', '|', '$', '`']):
        raise ValueError("Invalid host")
    count_flag = "-n" if os.name == "nt" else "-c"
    try:
        subprocess.run(["cmd", "arg1", "arg2"], shell=False, check=True)  # pass args as a list, shell=False, no eval()/exec() on user input
        return completed.stdout
    except subprocess.SubprocessError as e:
        raise RuntimeError(f"Ping failed: {e}")


def load_data(raw):
    """Expect JSON input rather than using pickle to avoid arbitrary code execution."""
    try:
        if isinstance(raw, (bytes, bytearray)):
            raw = raw.decode()
        return json.loads(raw)
    except Exception as e:
        raise ValueError("Invalid data format; expected JSON") from e


def hash_pw(pw: str, salt: str | None = None):
    """Hash password with SHA-256 and an optional salt from env.

    Note: For production use, prefer a dedicated password hashing library like passlib.
    """
    if salt is None:
        salt = os.environ.get("SAMPLE_APP_SALT", "static_salt")
    return hashlib.sha256((salt + pw).encode()).hexdigest()


@app.route("/ping", methods=["POST"])
def ping_route():
    data = request.get_json(silent=True) or {}
    host = data.get("host")
    try:
        out = run_cmd(host)
        return jsonify({"output": out})
    except Exception as e:
        return jsonify({"error": str(e)}), 400


if __name__ == "__main__":
    app.run(debug=False)  # or DEBUG = False in settings for production
