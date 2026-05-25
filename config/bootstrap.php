<?php

$config = array(
    'google_client_id' => getenv('GOOGLE_CLIENT_ID') ? getenv('GOOGLE_CLIENT_ID') : 'YOUR_GOOGLE_CLIENT_ID',
    'google_client_secret' => getenv('GOOGLE_CLIENT_SECRET') ? getenv('GOOGLE_CLIENT_SECRET') : 'YOUR_GOOGLE_CLIENT_SECRET',
    'google_redirect_uri' => getenv('GOOGLE_REDIRECT_URI') ? getenv('GOOGLE_REDIRECT_URI') : 'http://localhost/google-login-api/public/google-callback.php',
    'google_js_client_id' => getenv('GOOGLE_CLIENT_ID') ? getenv('GOOGLE_CLIENT_ID') : 'YOUR_GOOGLE_CLIENT_ID',
    'log_path' => __DIR__ . '/../logs/google-login.log',
    'default_scopes' => array('openid', 'email', 'profile'),
);

$localConfigPath = __DIR__ . '/bootstrap.local.php';
if (file_exists($localConfigPath)) {
    $localConfig = include $localConfigPath;
    if (is_array($localConfig)) {
        $config = array_merge($config, $localConfig);
    }
}

return $config;
