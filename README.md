# ShaSha API Signature Samples

This repository contains:
- Outgoing request signing samples
- Incoming callback signature verification samples

Languages:
- PHP
- Node.js
- TypeScript
- Go
- Python

## Canonical String

```text
METHOD\nPATH\nTIMESTAMP\nNONCE\nSHA256(raw_body)
```

Notes:
- `PATH` must match the exact request path used in signature verification (no leading slash), example: `api/v1/order`.
- `SHA256(raw_body)` must use exact raw bytes.
- For `GET` (or any request without body), use empty body `""` and hash of empty string: `SHA256("")`.
- For `POST/PUT/PATCH` (or any request with body), hash the real raw body bytes.
- This is HMAC signature verification, not decryption.

## Placeholder Values

Replace placeholders before running:
- `https://domain.com`
- `YOUR_API_TOKEN`
- `YOUR_API_SECRET`

## Run

```bash
# request signing
php php/signature.php
node node/signature.js
npm install --prefix typescript
npm run start --prefix typescript
go run go/signature.go
python3 python/signature.py

# callback signature verification
php php/callback_verify.php
node node/callback_verify.js
npm run callback --prefix typescript
go run go/callback_verify.go
python3 python/callback_verify.py
```
