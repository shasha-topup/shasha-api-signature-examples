<?php

declare(strict_types=1);

$baseUrl = 'https://domain.com';
$path = 'api/v1/order';
$token = 'YOUR_API_TOKEN';
$secret = 'YOUR_API_SECRET';
$method = 'POST'; // Change to GET for read endpoints.


// For GET METHOD, keep payload empty and body hash of empty string. For POST/PUT/PATCH, use actual payload and hash.
$payload = [
    'account_id' => '12345678',
    'additional_id' => '1020',
    'product_slug' => 'mlbb',
    'product_code' => '870',
]; // Set [] for GET.

$body = '';
if (in_array($method, ['POST', 'PUT', 'PATCH', 'DELETE'], true) && !empty($payload)) {
    $encoded = json_encode($payload, JSON_UNESCAPED_SLASHES);
    if ($encoded === false) {
        fwrite(STDERR, "failed to encode payload\n");
        exit(1);
    }
    $body = $encoded;
}


$timestamp = (string) time();
$nonce = bin2hex(random_bytes(16));
$bodyHash = hash('sha256', $body);

$canonical = implode("\n", [$method, $path, $timestamp, $nonce, $bodyHash]);
$signature = base64_encode(hash_hmac('sha256', $canonical, $secret, true));

$url = rtrim($baseUrl, '/') . '/' . ltrim($path, '/');
$headers = [
    'Accept: application/json',
    'Authorization: Bearer ' . $token,
    'SHA-Timestamp: ' . $timestamp,
    'SHA-Nonce: ' . $nonce,
    'SHA-Signature: ' . $signature,
];
if ($body !== '') {
    $headers[] = 'Content-Type: application/json';
}

$ch = curl_init($url);
$options = [
    CURLOPT_CUSTOMREQUEST => $method,
    CURLOPT_RETURNTRANSFER => true,
    CURLOPT_HTTPHEADER => $headers,
];
if ($body !== '') {
    $options[CURLOPT_POSTFIELDS] = $body;
}
curl_setopt_array($ch, $options);

$response = curl_exec($ch);
if ($response === false) {
    fwrite(STDERR, 'curl error: ' . curl_error($ch) . "\n");
    curl_close($ch);
    exit(1);
}

$code = curl_getinfo($ch, CURLINFO_HTTP_CODE);
curl_close($ch);

echo "HTTP {$code}\n";
echo $response . "\n";
