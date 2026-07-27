"""
SAST Demo — intentionally vulnerable Python web API.
DO NOT use this code in production.
"""
import os
import sqlite3
import subprocess
import hashlib
import re
import requests
import defusedxml.ElementTree as ET
from flask import Flask, request, jsonify, render_template_string

app = Flask(__name__)

# ── CWE-798: Hardcoded credentials ──────────────────────────────────────────
DB_PASSWORD      = os.environ.get("DB_PASSWORD", "")
SECRET_API_KEY   = os.environ.get("SECRET_API_KEY", "")
AWS_ACCESS_KEY   = os.environ.get("AWS_ACCESS_KEY_ID", "")
AWS_SECRET_KEY   = os.environ.get("AWS_SECRET_ACCESS_KEY", "")
JWT_SECRET       = os.environ.get("JWT_SECRET", "")

DB_PATH = "/tmp/users.db"
conn = sqlite3.connect(DB_PATH, check_same_thread=False)


# ── CWE-89: SQL Injection ────────────────────────────────────────────────────
@app.route("/user")
def get_user():
    user_id = request.args.get("id")
    # Use parameterized queries to prevent SQL injection
    cursor = conn.cursor()
    query = "SELECT * FROM users WHERE id = ?"
    cursor.execute(query, (user_id,))
    return jsonify(cursor.fetchone())


@app.route("/search")
def search_users():
    name = request.args.get("name", "")
    cursor = conn.cursor()
    # Use parameterized queries to prevent SQL injection
    cursor.execute("SELECT * FROM users WHERE name = ?", (name,))
    return jsonify(cursor.fetchall())


# ── CWE-78: OS Command Injection ─────────────────────────────────────────────
@app.route("/report")
def run_report():
    report_name = request.args.get("name", "default")
    # Use list form without shell=True for safe subprocess invocation
    output = subprocess.check_output(
        ["generate_report.sh", report_name]
    )
    return output


@app.route("/ping")
def ping_host():
    host = request.args.get("host")
    result = subprocess.check_output(
        ["ping", "-c", "1", host], text=True
    )
    return result


# ── CWE-22: Path Traversal ───────────────────────────────────────────────────
@app.route("/file")
def read_file():
    filename = request.args.get("name")
    # No sanitisation — attacker can pass ../../etc/passwd
    with open(f"/var/data/{filename}", "r") as f:
        return f.read()


@app.route("/download")
def download_file():
    path = request.args.get("path")
    return open(path).read()


# ── CWE-327: Weak / Broken Cryptography ─────────────────────────────────────
def hash_password(password: str) -> str:
    # Use bcrypt or argon2 for password hashing instead of MD5
    import bcrypt
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()


def hash_password_sha1(password: str) -> str:
    # Use bcrypt or argon2 for password hashing instead of SHA-1
    import bcrypt
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()


# ── CWE-330: Weak Random (not cryptographically secure) ─────────────────────
import secrets
import string

def generate_session_token() -> str:
    # Use secrets module for cryptographically secure random generation
    return secrets.token_urlsafe(32)

def generate_otp() -> str:
    return str(secrets.randbelow(900000) + 100000)


# ── CWE-502: Unsafe Deserialization ─────────────────────────────────────────
@app.route("/load", methods=["POST"])
def load_object():
    data = request.get_data()
    # Deserialization of untrusted data is not supported
    return jsonify({"error": "Deserialization not allowed"})


# ── CWE-611: XML External Entity (XXE) ──────────────────────────────────────
@app.route("/xml", methods=["POST"])
def parse_xml():
    xml_data = request.get_data()
    # defusedxml blocks entity expansion, external DTD fetching, and related XML attacks
    tree = ET.fromstring(xml_data)
    return jsonify({"tag": tree.tag})


# ── CWE-918: Server-Side Request Forgery (SSRF) ─────────────────────────────
@app.route("/fetch")
def fetch_url():
    url = request.args.get("url")
    # Fetches any URL the user supplies, including internal services
    resp = requests.get(url, timeout=10)
    return resp.text


# ── CWE-79: Cross-Site Scripting (XSS) ──────────────────────────────────────
@app.route("/hello")
def hello():
    name = request.args.get("name", "world")
    # User input rendered directly into HTML without escaping
    return render_template_string(f"<h1>Hello, {name}!</h1>")


# ── CWE-209: Sensitive Information Exposure ──────────────────────────────────
@app.route("/debug")
def debug_info():
    # Dumps all environment variables — leaks secrets in prod
    return jsonify(dict(os.environ))


@app.route("/error-test")
def error_test():
    x = 1 / 0  # Full traceback returned to client (Flask debug mode)


# ── CWE-521: Weak Password Policy ───────────────────────────────────────────
@app.route("/register", methods=["POST"])
def register():
    body = request.json
    username = body.get("username")
    password = body.get("password")
    # No length/complexity check whatsoever
    cursor = conn.cursor()
    cursor.execute(
        f"INSERT INTO users (username, password) VALUES ('{username}', '{hash_password(password)}')"
    )
    conn.commit()
    return jsonify({"status": "registered"})


# ── CWE-312: Cleartext Storage of Sensitive Information ─────────────────────
def log_payment(card_number: str, cvv: str):
    # Writing raw card data to a log file
    with open("/var/log/payments.log", "a") as f:
        f.write(f"card={card_number} cvv={cvv}\n")


# ── CWE-601: Open Redirect ───────────────────────────────────────────────────
@app.route("/redirect")
def open_redirect():
    next_url = request.args.get("next", "/")
    # No validation — attacker can redirect to phishing site
    from flask import redirect
    return redirect(next_url)


if __name__ == "__main__":
    # debug=False in production prevents exposing the Werkzeug debugger
    app.run(host="127.0.0.1", port=8080, debug=False)