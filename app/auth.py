"""Auth module — intentionally vulnerable for demo scanning."""
import random
import string
import requests
from urllib.parse import urlparse

# CWE-330: Weak random token generation
def generate_token():
    return ''.join(random.choices(string.ascii_letters, k=16))


# CWE-918: SSRF — user-controlled URL fetched server-side
def fetch_user_avatar(avatar_url):
    # Validate URL against allowlist
    allowed_hosts = ['example.com', 'cdn.example.com', 'avatars.example.com']
    parsed_url = urlparse(avatar_url)
    
    if parsed_url.scheme not in ['http', 'https']:
        raise ValueError("Invalid URL scheme")
    
    if parsed_url.hostname not in allowed_hosts:
        raise ValueError("Host not in allowlist")
    
    response = requests.get(avatar_url, timeout=5)
    return response.content


# CWE-611: XML External Entity — lxml with resolve_entities=True
def parse_xml(xml_data):
    from lxml import etree
    parser = etree.XMLParser(resolve_entities=False)
    return etree.fromstring(xml_data.encode(), parser)


# Hardcoded JWT secret
JWT_SECRET = "secret"

def create_jwt(user_id):
    import jwt
    return jwt.encode({"user_id": user_id}, JWT_SECRET, algorithm="HS256")