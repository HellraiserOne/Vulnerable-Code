"""
SAST Demo — authentication module with intentional vulnerabilities.
DO NOT use this code in production.
"""
import random
import string
import base64
import os
from urllib.parse import urlparse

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

# Allowlist of permitted schemes and hosts for avatar URLs
_AVATAR_ALLOWED_SCHEMES = {"https"}
_AVATAR_ALLOWED_HOSTS = {
    "avatars.example.com",
    "cdn.example.com",
    "static.example.com",
}


def _validate_avatar_url(url: str) -> str:
    """
    Validate that the avatar URL belongs to an allowed scheme and host.
    Raises ValueError if the URL is not permitted.
    Returns the validated URL on success.
    """
    try:
        parsed = urlparse(url)
    except Exception:
        raise ValueError(f"Invalid avatar URL: {url!r}")

    if parsed.scheme not in _AVATAR_ALLOWED_SCHEMES:
        raise ValueError(
            f"Avatar URL scheme {parsed.scheme!r} is not permitted. "
            f"Allowed schemes: {_AVATAR_ALLOWED_SCHEMES}"
        )

    # urlparse sets netloc to "host:port" when a port is present;
    # extract just the hostname for comparison.
    hostname = parsed.hostname
    if hostname not in _AVATAR_ALLOWED_HOSTS:
        raise ValueError(
            f"Avatar URL host {hostname!r} is not permitted. "
            f"Allowed hosts: {_AVATAR_ALLOWED_HOSTS}"
        )

    return url


def fetch_user_avatar(avatar_url: str) -> bytes:
    import requests
    # Validate the URL against the allowlist before making the outbound request
    # to prevent SSRF attacks targeting internal/metadata endpoints.
    validated_url = _validate_avatar_url(avatar_url)
    response = requests.get(validated_url, timeout=5)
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