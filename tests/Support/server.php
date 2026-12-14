<?php
// Router for `php -S`: the fake Ogbon over real HTTP, to test CurlHttpClient.
require __DIR__ . '/../../vendor/autoload.php';
if (isset($_GET['sleep'])) {
    usleep((int) $_GET['sleep'] * 1000);
}
$res = Ogbon\Tests\Support\FakeOgbon::answer(
    (string) parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH),
    $_SERVER['HTTP_AUTHORIZATION'] ?? '',
    json_decode((string) file_get_contents('php://input'), true) ?: [],
);
http_response_code($res['status']);
header('Content-Type: application/json');
echo $res['body'];
