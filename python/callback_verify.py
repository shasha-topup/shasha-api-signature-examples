import base64
import hashlib
import hmac
import time

# Callback signature verification sample.
# In real webhook endpoint, use incoming request values from your framework.

secret = "API_SECRET"
max_skew_seconds = 900

method = "POST"
path = "YOUR_CALLBACK_PATH"  # example: "api/v1/callback"
timestamp = "REPLACE_WITH_INCOMING_TIMESTAMP"
nonce = "REPLACE_WITH_INCOMING_NONCE"
incoming_signature = "REPLACE_WITH_INCOMING_SHA_SIGNATURE"
raw_body = '{"success":true,"summary_order_id":"1h1771265688STJcT","transactions":[{"id":13334,"status":"SUCCESS"}]}'

if not timestamp.isdigit():
    print("invalid timestamp")
    raise SystemExit(1)

if abs(int(time.time()) - int(timestamp)) > max_skew_seconds:
    print("timestamp expired")
    raise SystemExit(1)

body_hash = hashlib.sha256(raw_body.encode("utf-8")).hexdigest()
canonical = "\n".join([
    method.upper(),
    path,
    timestamp,
    nonce,
    body_hash,
])

expected_signature = base64.b64encode(
    hmac.new(secret.encode("utf-8"), canonical.encode("utf-8"), hashlib.sha256).digest()
).decode("utf-8")

is_valid = hmac.compare_digest(expected_signature, incoming_signature)

print("expected_signature:", expected_signature)
print("is_valid:", is_valid)
