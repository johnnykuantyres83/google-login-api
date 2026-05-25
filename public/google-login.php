<?php

session_start();

$config = include dirname(__DIR__) . '/config/bootstrap.php';
require_once dirname(__DIR__) . '/src/GoogleOAuthClient.php';

$client = new GoogleOAuthClient($config);

function google_generate_state()
{
    if (function_exists('openssl_random_pseudo_bytes')) {
        $bytes = openssl_random_pseudo_bytes(16);
        if ($bytes !== false) {
            return bin2hex($bytes);
        }
    }

    return sha1(uniqid('', true) . mt_rand());
}

$state = google_generate_state();
$_SESSION['google_oauth_state'] = $state;

$authUrl = $client->getAuthorizationUrl($state);
if ($authUrl === false) {
    if (function_exists('http_response_code')) {
        http_response_code(500);
    }

    header('Content-Type: application/json');
    echo json_encode(array(
        'success' => false,
        'message' => 'Google login failed. Please try again.',
    ));
    exit;
}

header('Location: ' . $authUrl);
exit;
