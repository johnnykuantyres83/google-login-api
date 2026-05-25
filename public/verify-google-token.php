<?php

session_start();

header('Content-Type: application/json');

$config = include dirname(__DIR__) . '/config/bootstrap.php';
require_once dirname(__DIR__) . '/src/GoogleOAuthClient.php';

$client = new GoogleOAuthClient($config);

function google_json_response(array $payload, $statusCode = 200)
{
    if (function_exists('http_response_code')) {
        http_response_code($statusCode);
    }

    echo json_encode($payload, JSON_PRETTY_PRINT);
    exit;
}

function google_read_request_token()
{
    $token = '';

    if (isset($_POST['credential'])) {
        $token = trim($_POST['credential']);
    } elseif (isset($_POST['token'])) {
        $token = trim($_POST['token']);
    } elseif (isset($_POST['id_token'])) {
        $token = trim($_POST['id_token']);
    } else {
        $rawBody = file_get_contents('php://input');
        if ($rawBody !== false && trim($rawBody) !== '') {
            $decoded = json_decode($rawBody, true);
            if (is_array($decoded)) {
                if (isset($decoded['credential'])) {
                    $token = trim($decoded['credential']);
                } elseif (isset($decoded['token'])) {
                    $token = trim($decoded['token']);
                } elseif (isset($decoded['id_token'])) {
                    $token = trim($decoded['id_token']);
                }
            }
        }
    }

    return $token;
}

function google_build_profile(array $payload)
{
    return array(
        'google_id' => isset($payload['sub']) ? $payload['sub'] : '',
        'email' => isset($payload['email']) ? strtolower($payload['email']) : '',
        'name' => isset($payload['name']) ? $payload['name'] : '',
        'picture' => isset($payload['picture']) ? $payload['picture'] : '',
        'email_verified' => isset($payload['email_verified']) ? ($payload['email_verified'] === true || $payload['email_verified'] === 'true' || $payload['email_verified'] === 1 || $payload['email_verified'] === '1') : false,
        'given_name' => isset($payload['given_name']) ? $payload['given_name'] : '',
        'family_name' => isset($payload['family_name']) ? $payload['family_name'] : '',
        'locale' => isset($payload['locale']) ? $payload['locale'] : '',
    );
}

$token = google_read_request_token();
if ($token === '') {
    $client->logFailure('Invalid Google token', array(
        'action' => 'verify_endpoint',
        'reason' => 'Missing token',
    ));
    google_json_response(array(
        'success' => false,
        'message' => 'Google login failed. Please try again.',
    ), 400);
}

$payload = false;
if (substr_count($token, '.') >= 2) {
    $payload = $client->verifyIdToken($token);
} else {
    $payload = $client->verifyAccessToken($token);
}

if ($payload === false) {
    google_json_response(array(
        'success' => false,
        'message' => 'Google login failed. Please try again.',
    ), 400);
}

$profile = google_build_profile($payload);
$_SESSION['google_profile'] = $profile;

google_json_response(array(
    'success' => true,
    'message' => 'Google token verified successfully.',
    'profile' => $profile,
));
