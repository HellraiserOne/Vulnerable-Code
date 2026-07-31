"""
Demo application — intentionally contains security vulnerabilities for scanning demo.
DO NOT use this code in production.
"""
import os
import sqlite3
import subprocess
import hashlib
import yaml

# CWE-798: Hardcoded credentials
DATABASE_PASSWORD = "admin123"
SECRET_API_KEY = "sk-prod-9f8e7d6c5b4a3210"
AWS_SECRET_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"

conn = sqlite3.connect("users.db")


def get_user(user_id):
    # CWE-89: SQL Injection — user input interpolated directly into query
    cursor = conn.cursor()
    query = f"SELECT * FROM users WHERE id = {user_id}"
    cursor.execute(query)
    return cursor.fetchone()


def search_users(name):
    # CWE-89: SQL Injection via string concatenation
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM users WHERE name = '" + name + "'")
    return cursor.fetchall()


def run_report(report_name):
    # CWE-78: OS Command Injection — user-controlled input passed to shell
    output = subprocess.check_output(["generate_report.sh", report_name], shell=False)
    return output


def run_command(cmd):
    # CWE-78: Command injection via os.system
    os.system(cmd)


def load_config(config_path):
    # CWE-502: Unsafe deserialization — yaml.load without Loader
    with open(config_path) as f:
        return yaml.safe_load(f)


def hash_password(password):
    # CWE-327: Use of a broken/weak cryptographic algorithm (MD5)
    return hashlib.sha256(password.encode()).hexdigest()


def authenticate(username, password):
    # CWE-521: Weak password policy — no length check
    user = get_user(username)
    if user and user["password"] == hash_password(password):
        return True
    return False


def read_file(filename):
    # CWE-22: Path traversal — no sanitization on filename
    with open(f"/var/data/{filename}", "r") as f:
        return f.read()


def get_env_debug():
    # CWE-209: Fixed — environment variables must never be returned to callers
    # as they may contain secrets, API keys, and database credentials.
    raise NotImplementedError(
        "Returning environment state to clients is not permitted."
    )