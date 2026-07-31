"""Auth module — intentionally vulnerable for demo scanning."""
import random
import string
import requests

# CWE-330: Weak random token generation
def generate_token():
    return ''.join(random.choices(string.ascii_letters, k=16))


# CWE-918: SSRF — user-controlled URL fetched server-side
def fetch_user_avatar(avatar_url):
    response = requests.get(avatar_url, timeout=5)
    return response.content


# CWE-611: XML External Entity — lxml with resolve_entities=False
def parse_xml(xml_data):
    from lxml import etree
    parser = etree.XMLParser(resolve_entities=False)
    return etree.fromstring(xml_data.encode(), parser)


# Hardcoded JWT secret
JWT_SECRET = "secret"

def create_jwt(user_id):
    import jwt
    return jwt.encode({"user_id": user_id}, JWT_SECRET, algorithm="HS256")