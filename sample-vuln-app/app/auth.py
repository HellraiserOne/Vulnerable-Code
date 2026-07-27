"""
SAST Demo — authentication module with intentional vulnerabilities.
DO NOT use this code in production.
"""
import random
import string
import base64
import os

# ── CWE-798: Hardcoded JWT secret ───────────────────────────────────────────
JWT_SECRET = os.getenv("JWT_SECRET", "")
if not JWT_SECRET:
    raise ValueError("JWT_SECRET environment variable must be set")
ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD", "")
if not ADMIN_PASSWORD:
    raise ValueError("ADMIN_PASSWORD environment variable must be set")


def create_jwt(user_id: int) -> str:
    import jwt  # PyJWT
    # Hardcoded weak secret used to sign tokens
    return jwt.encode({"user_id": user_id}, JWT_SECRET, algorithm="HS256")


def verify_jwt(token: str) -> dict:
    import jwt
    # algorithm=None allows alg:none attack (unsigned tokens accepted)
    return jwt.decode(token, JWT_SECRET, algorithms=["none", "HS256"])


# ── CWE-330: Weak token generation ──────────────────────────────────────────
def generate_password_reset_token() -> str:
    # Predictable — should use secrets.token_urlsafe()
    return "".join(random.choices(string.ascii_lowercase, k=20))


# ── CWE-916: Weak password hashing (no salt, fast hash) ─────────────────────
import hashlib

def store_password(password: str) -> str:
    # MD5 with no salt — trivially rainbow-table attacked
    return hashlib.md5(password.encode(), usedforsecurity=False).hexdigest()


# ── CWE-259: Hardcoded password used in comparison ──────────────────────────
def is_admin(username: str, password: str) -> bool:
    if username == "admin" and password == "admin123":
        return True
    return False


# ── CWE-256: Plaintext credential storage ────────────────────────────────────
def save_credentials(username: str, password: str):
    # Stores credentials in plaintext
    with open("/tmp/creds.txt", "a") as f:
        f.write(f"{username}:{password}\n")


# ── CWE-918: SSRF via avatar fetch ──────────────────────────────────────────
def fetch_user_avatar(avatar_url: str) -> bytes:
    import requests
    # Attacker controls the URL — can reach internal metadata endpoints
    response = requests.get(avatar_url, timeout=5)
    return response.content


# ── CWE-611: XXE via lxml ────────────────────────────────────────────────────
def parse_saml_response(xml_data: str):
    from lxml import etree
    # resolve_entities=True enables XXE
    parser = etree.XMLParser(resolve_entities=True, no_network=False)
    return etree.fromstring(xml_data.encode(), parser)


# ── CWE-285: Missing authorisation check ────────────────────────────────────
def delete_user(requesting_user_id: int, target_user_id: int):
    # No check that requesting_user_id is an admin
    import sqlite3
    conn = sqlite3.connect("/tmp/users.db")
    conn.execute(f"DELETE FROM users WHERE id = {target_user_id}")
    conn.commit()


# ── CWE-614: Missing Secure flag on session cookie ──────────────────────────
def set_session_cookie(response, session_id: str):
    # Missing secure=True, httponly=True, samesite
    response.set_cookie("session", session_id)
    return response