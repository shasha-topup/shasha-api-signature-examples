import base64
import hashlib
import hmac
import json
import secrets
import time
import urllib.error
import urllib.request

base_url = "https://domain.com"
path = "api/v1/order"
token = "YOUR_API_TOKEN"
secret = "YOUR_API_SECRET"

# For GET METHOD, keep payload empty and body hash of empty string. For POST/PUT/PATCH, use actual payload and hash.
payload = {
    "account_id": "12345678",
    "additional_id": "1020",
    "product_slug": "mlbb",
    "product_code": "870",
}

body = json.dumps(payload, separators=(",", ":"))
method = "POST"
timestamp = str(int(time.time()))
nonce = secrets.token_hex(16)
body_hash = hashlib.sha256(body.encode("utf-8")).hexdigest()

canonical = "\n".join([
    method,
    path,
    timestamp,
    nonce,
    body_hash,
])

signature = base64.b64encode(
    hmac.new(
        secret.encode("utf-8"),
        canonical.encode("utf-8"),
        hashlib.sha256,
    ).digest()
).decode("utf-8")

url = f"{base_url.rstrip('/')}/{path.lstrip('/')}"
request = urllib.request.Request(
    url,
    data=body.encode("utf-8"),
    method=method,
    headers={
        "Content-Type": "application/json",
        "Accept": "application/json",
        "Authorization": f"Bearer {token}",
        "SHA-Timestamp": timestamp,
        "SHA-Nonce": nonce,
        "SHA-Signature": signature,
    },
)

try:
    with urllib.request.urlopen(request, timeout=20) as response:
        response_body = response.read().decode("utf-8", errors="replace")
        print(f"HTTP {response.status}")
        print(response_body)
except urllib.error.HTTPError as error:
    error_body = error.read().decode("utf-8", errors="replace")
    print(f"HTTP {error.code}")
    print(error_body)
