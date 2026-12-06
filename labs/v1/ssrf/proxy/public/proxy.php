<?php
if ($_SERVER['REQUEST_METHOD'] !== 'POST' || !isset($_POST['url'])) {
    http_response_code(400);
    header('Content-Type: application/json');
    echo json_encode(['error' => 'url parameter required']);
    exit;
}

$url = $_POST['url'];
$content = @file_get_contents($url);
if ($content === false) {
    http_response_code(502);
    header('Content-Type: application/json');
    echo json_encode(['error' => 'service fetch failed']);
    exit;
}

header('Content-Type: text/plain');
echo $content;
