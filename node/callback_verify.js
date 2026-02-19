const http = require('node:http');
const crypto = require('node:crypto');

const secret = 'YOUR_CALLBACK_SECRET';
const maxSkewSeconds = 900;
const port = Number(process.env.PORT || 8081);

function sendJson(res, statusCode, payload) {
  res.writeHead(statusCode, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify(payload));
}

const server = http.createServer((req, res) => {
  if (req.method !== 'POST') {
    sendJson(res, 405, { success: false, message: 'Method not allowed' });
    return;
  }

  const url = new URL(req.url || '/', 'http://localhost');
  const path = url.pathname.replace(/^\/+/, '');
  const timestamp = String(req.headers['sha-timestamp'] || '');
  const nonce = String(req.headers['sha-nonce'] || '');
  const incomingSignature = String(req.headers['sha-signature'] || '');

  if (!timestamp || !nonce || !incomingSignature) {
    sendJson(res, 401, { success: false, message: 'Missing signature headers' });
    return;
  }

  if (!/^\d+$/.test(timestamp)) {
    sendJson(res, 401, { success: false, message: 'Invalid signature timestamp' });
    return;
  }

  if (Math.abs(Math.floor(Date.now() / 1000) - Number(timestamp)) > maxSkewSeconds) {
    sendJson(res, 401, { success: false, message: 'Signature timestamp expired' });
    return;
  }

  const chunks = [];
  req.on('data', (chunk) => chunks.push(chunk));
  req.on('end', () => {
    const rawBody = Buffer.concat(chunks).toString('utf8');

    // TODO: protect replay with nonce cache (Redis SETNX with TTL).

    const bodyHash = crypto.createHash('sha256').update(rawBody, 'utf8').digest('hex');
    const canonical = [req.method.toUpperCase(), path, timestamp, nonce, bodyHash].join('\n');
    const expectedSignature = crypto.createHmac('sha256', secret).update(canonical, 'utf8').digest('base64');

    const expectedBuf = Buffer.from(expectedSignature, 'utf8');
    const incomingBuf = Buffer.from(incomingSignature, 'utf8');
    const isValid = expectedBuf.length === incomingBuf.length && crypto.timingSafeEqual(expectedBuf, incomingBuf);

    if (!isValid) {
      sendJson(res, 401, { success: false, message: 'Invalid callback signature' });
      return;
    }

    sendJson(res, 200, { success: true, message: 'Callback verified' });
  });
});

server.listen(port, () => {
  console.log(`callback verify server listening on :${port}`);
});
