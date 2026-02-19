<?php

declare(strict_types=1);

$secret = 'API_SECRET';
$maxSkewSeconds = 900;

function respond(int $status, array $payload): never
{
    http_response_code($status);
    header('Content-Type: application/json');
    echo json_encode($payload, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    exit;
}

$method = strtoupper((string) ($_SERVER['REQUEST_METHOD'] ?? 'GET'));
if ($method !== 'POST') {
    respond(405, ['success' => false, 'message' => 'Method not allowed']);
}

$uri = (string) ($_SERVER['REQUEST_URI'] ?? '/');
$path = ltrim((string) parse_url($uri, PHP_URL_PATH), '/');
$timestamp = (string) ($_SERVER['HTTP_SHA_TIMESTAMP'] ?? '');
$nonce = (string) ($_SERVER['HTTP_SHA_NONCE'] ?? '');
$incomingSignature = (string) ($_SERVER['HTTP_SHA_SIGNATURE'] ?? '');
$rawBody = file_get_contents('php://input') ?: '';

if ($timestamp === '' || $nonce === '' || $incomingSignature === '') {
    respond(401, ['success' => false, 'message' => 'Missing signature headers']);
}

if (!ctype_digit($timestamp)) {
    respond(401, ['success' => false, 'message' => 'Invalid signature timestamp']);
}

if (abs(time() - (int) $timestamp) > $maxSkewSeconds) {
    respond(401, ['success' => false, 'message' => 'Signature timestamp expired']);
}

// TODO: protect replay with nonce cache (Redis SETNX with TTL).

$bodyHash = hash('sha256', $rawBody);
$canonical = implode("\n", [$method, $path, $timestamp, $nonce, $bodyHash]);
$expectedSignature = base64_encode(hash_hmac('sha256', $canonical, $secret, true));

if (!hash_equals($expectedSignature, $incomingSignature)) {
    respond(401, ['success' => false, 'message' => 'Invalid callback signature']);
}

respond(200, ['success' => true, 'message' => 'Callback verified']);
