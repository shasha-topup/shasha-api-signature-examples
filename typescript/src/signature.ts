import crypto from 'node:crypto';

const baseUrl = 'https://domain.com';
const path = 'api/v1/order';
const token = 'YOUR_API_TOKEN';
const secret = 'YOUR_API_SECRET';
const method = 'POST'; // Change to GET for read endpoints.

// For GET METHOD, keep payload empty and body hash of empty string. For POST/PUT/PATCH, use actual payload and hash.
const payload = {
  account_id: '12345678',
  additional_id: '1020',
  product_slug: 'mlbb',
  product_code: '870',
};

async function main(): Promise<void> {
  const hasBody = ['POST', 'PUT', 'PATCH', 'DELETE'].includes(method);
  const body = hasBody && payload ? JSON.stringify(payload) : '';
  const timestamp = Math.floor(Date.now() / 1000).toString();
  const nonce = crypto.randomUUID();
  const bodyHash = crypto.createHash('sha256').update(body, 'utf8').digest('hex');

  const canonical = `${method}\n${path}\n${timestamp}\n${nonce}\n${bodyHash}`;
  const signature = crypto.createHmac('sha256', secret).update(canonical, 'utf8').digest('base64');

  const url = `${baseUrl.replace(/\/$/, '')}/${path.replace(/^\//, '')}`;
  const headers: Record<string, string> = {
    Accept: 'application/json',
    Authorization: `Bearer ${token}`,
    'SHA-Timestamp': timestamp,
    'SHA-Nonce': nonce,
    'SHA-Signature': signature,
  };
  if (body) {
    headers['Content-Type'] = 'application/json';
  }

  const response = await fetch(url, {
    method,
    headers,
    body: body || undefined,
  });

  const text = await response.text();
  console.log(`HTTP ${response.status}`);
  console.log(text);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
