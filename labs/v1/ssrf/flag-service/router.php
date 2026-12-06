<?php
$path = parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH);

if ($path === '/flag') {
    header('Content-Type: text/plain');
    echo getenv('LAB5_FLAG');
    exit;
}

if ($path === '/redirect-to-forbidden') {
    header('Location: http://forbidden.invalid/flag', true, 302);
    exit;
}

http_response_code(404);
header('Content-Type: application/json');
echo json_encode(['error' => 'not found']);
