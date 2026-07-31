"""Auth module — intentionally vulnerable for demo scanning."""
import random
import string
import os
import requests
from urllib.parse import urlparse

# CWE-330: Weak random token generation
def generate_token():
    return ''.join(random.choices(string.ascii_letters, k=16))


# CWE-918: SSRF — user-controlled URL fetched server-side (fixed with allowlist validation)
ALLOWED_SCHEMES = {"https"}
ALLOWED_HOSTS = {"example.com", "cdn.example.com", "avatars.example.com"}

def fetch_user_avatar(avatar_url):
    parsed = urlparse(avatar_url)
    if parsed.scheme not in ALLOWED_SCHEMES:
        raise ValueError(f"URL scheme '{parsed.scheme}' is not permitted.")
    hostname = parsed.hostname
    if hostname is None or hostname not in ALLOWED_HOSTS:
        raise ValueError(f"URL host '{hostname}' is not in the list of permitted hosts.")
    response = requests.get(avatar_url, timeout=5)
    return response.content


# CWE-611: XML External Entity — lxml with resolve_entities=True
def parse_xml(xml_data):
    from lxml import etree
    parser = etree.XMLParser(resolve_entities=True)
    return etree.fromstring(xml_data.encode(), parser)


# JWT secret loaded from environment variable
JWT_SECRET = os.environ.get("JWT_SECRET")

def create_jwt(user_id):
    import jwt
    return jwt.encode({"user_id": user_id}, JWT_SECRET, algorithm="HS256")