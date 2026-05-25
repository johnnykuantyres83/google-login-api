<?php

session_start();

header('Content-Type: application/json');

$config = include dirname(__DIR__) . '/config/bootstrap.php';
require_once dirname(__DIR__) . '/src/GoogleOAuthClient.php';

$client = new GoogleOAuthClient($config);

function google_callback_response(array $payload, $statusCode = 200)
{
    if (function_exists('http_response_code')) {
        http_response_code($statusCode);
    }

    echo json_encode($payload, JSON_PRETTY_PRINT);
    exit;
}

function google_extract_profile(array $tokenData, array $userInfo)
{
    $profile = array(
        'google_id' => '',
        'email' => '',
        'name' => '',
        'picture' => '',
        'email_verified' => false,
        'given_name' => '',
        'family_name' => '',
        'locale' => '',
    );

    if (isset($tokenData['sub'])) {
        $profile['google_id'] = $tokenData['sub'];
    } elseif (isset($userInfo['sub'])) {
        $profile['google_id'] = $userInfo['sub'];
    }

    if (isset($userInfo['email'])) {
        $profile['email'] = strtolower($userInfo['email']);
    } elseif (isset($tokenData['email'])) {
        $profile['email'] = strtolower($tokenData['email']);
    }

    if (isset($userInfo['name'])) {
        $profile['name'] = $userInfo['name'];
    } elseif (isset($tokenData['name'])) {
        $profile['name'] = $tokenData['name'];
    }

    if (isset($userInfo['picture'])) {
        $profile['picture'] = $userInfo['picture'];
    } elseif (isset($tokenData['picture'])) {
        $profile['picture'] = $tokenData['picture'];
    }

    if (isset($userInfo['email_verified'])) {
        $profile['email_verified'] = (bool) $userInfo['email_verified'];
    } elseif (isset($tokenData['email_verified'])) {
        $profile['email_verified'] = $tokenData['email_verified'] === true || $tokenData['email_verified'] === 'true' || $tokenData['email_verified'] === 1 || $tokenData['email_verified'] === '1';
    }

    if (isset($userInfo['given_name'])) {
        $profile['given_name'] = $userInfo['given_name'];
    } elseif (isset($tokenData['given_name'])) {
        $profile['given_name'] = $tokenData['given_name'];
    }

    if (isset($userInfo['family_name'])) {
        $profile['family_name'] = $userInfo['family_name'];
    } elseif (isset($tokenData['family_name'])) {
        $profile['family_name'] = $tokenData['family_name'];
    }

    if (isset($userInfo['locale'])) {
        $profile['locale'] = $userInfo['locale'];
    } elseif (isset($tokenData['locale'])) {
        $profile['locale'] = $tokenData['locale'];
    }

    return $profile;
}

$code = isset($_GET['code']) ? trim($_GET['code']) : '';
$state = isset($_GET['state']) ? trim($_GET['state']) : '';
$expectedState = isset($_SESSION['google_oauth_state']) ? $_SESSION['google_oauth_state'] : '';

if ($code === '') {
    $client->logFailure('Missing authorization code', array(
        'action' => 'callback',
    ));
    google_callback_response(array(
        'success' => false,
        'message' => 'Google login failed. Please try again.',
    ), 400);
}

if ($expectedState === '' || $state === '' || !hash_equals($expectedState, $state)) {
    $client->logFailure('Invalid Google token', array(
        'action' => 'callback',
        'reason' => 'State mismatch',
    ));
    google_callback_response(array(
        'success' => false,
        'message' => 'Google login failed. Please try again.',
    ), 400);
}

unset($_SESSION['google_oauth_state']);

$tokenData = $client->exchangeCodeForToken($code);
if ($tokenData === false) {
    google_callback_response(array(
        'success' => false,
        'message' => 'Google login failed. Please try again.',
    ), 400);
}

$verifiedToken = false;
if (isset($tokenData['id_token'])) {
    $verifiedToken = $client->verifyIdToken($tokenData['id_token']);
}

if ($verifiedToken === false) {
    google_callback_response(array(
        'success' => false,
        'message' => 'Google login failed. Please try again.',
    ), 400);
}

$userInfo = $client->fetchUserInfo(isset($tokenData['access_token']) ? $tokenData['access_token'] : '');
if ($userInfo === false) {
    google_callback_response(array(
        'success' => false,
        'message' => 'Google login failed. Please try again.',
    ), 400);
}

$profile = google_extract_profile($verifiedToken, $userInfo);
$_SESSION['google_profile'] = $profile;

google_callback_response(array(
    'success' => true,
    'message' => 'Google login completed successfully.',
    'profile' => $profile,
));
