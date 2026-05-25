<?php

class GoogleOAuthClient
{
    private $clientId;
    private $clientSecret;
    private $redirectUri;
    private $logPath;
    private $lastError = '';

    private $authorizationEndpoint = 'https://accounts.google.com/o/oauth2/v2/auth';
    private $tokenEndpoint = 'https://oauth2.googleapis.com/token';
    private $userinfoEndpoint = 'https://openidconnect.googleapis.com/v1/userinfo';
    private $tokenInfoEndpoint = 'https://oauth2.googleapis.com/tokeninfo';

    public function __construct(array $config)
    {
        $this->clientId = isset($config['google_client_id']) ? trim($config['google_client_id']) : '';
        $this->clientSecret = isset($config['google_client_secret']) ? trim($config['google_client_secret']) : '';
        $this->redirectUri = isset($config['google_redirect_uri']) ? trim($config['google_redirect_uri']) : '';
        $this->logPath = isset($config['log_path']) ? $config['log_path'] : '';
    }

    public function getLastError()
    {
        return $this->lastError;
    }

    public function logFailure($message, array $context = array())
    {
        $this->logError($message, $context);
    }

    public function getAuthorizationUrl($state, array $scopes = array())
    {
        if (!$this->isLoginConfigured()) {
            $this->logError('Missing client ID or client secret', array('action' => 'build_authorization_url'));
            return false;
        }

        $defaultScopes = array('openid', 'email', 'profile');
        $scopes = array_values(array_unique(array_merge($defaultScopes, $scopes)));

        $query = http_build_query(array(
            'client_id' => $this->clientId,
            'redirect_uri' => $this->redirectUri,
            'response_type' => 'code',
            'scope' => implode(' ', $scopes),
            'state' => $state,
            'access_type' => 'online',
            'include_granted_scopes' => 'true',
            'prompt' => 'select_account',
        ), '', '&');

        return $this->authorizationEndpoint . '?' . $query;
    }

    public function exchangeCodeForToken($code)
    {
        if (!$this->isLoginConfigured()) {
            $this->logError('Missing client ID or client secret', array('action' => 'exchange_code_for_token'));
            return false;
        }

        $code = trim((string) $code);
        if ($code === '') {
            $this->logError('Missing authorization code', array('action' => 'exchange_code_for_token'));
            return false;
        }

        $response = $this->curlRequest($this->tokenEndpoint, 'POST', array(
            'Content-Type: application/x-www-form-urlencoded',
            'Accept: application/json',
        ), http_build_query(array(
            'code' => $code,
            'client_id' => $this->clientId,
            'client_secret' => $this->clientSecret,
            'redirect_uri' => $this->redirectUri,
            'grant_type' => 'authorization_code',
        ), '', '&'));

        if ($response === false) {
            $this->logError('Failed to exchange authorization code', array('action' => 'exchange_code_for_token'));
            return false;
        }

        $data = $this->decodeJsonResponse($response['body'], 'Failed to exchange authorization code');
        if ($data === false) {
            return false;
        }

        if (isset($data['error'])) {
            $this->logError('Google API error response', array(
                'action' => 'exchange_code_for_token',
                'error' => isset($data['error']) ? $data['error'] : '',
                'error_description' => isset($data['error_description']) ? $data['error_description'] : '',
                'http_status' => $response['status'],
            ));
            return false;
        }

        if (!isset($data['access_token'])) {
            $this->logError('Failed to exchange authorization code', array(
                'action' => 'exchange_code_for_token',
                'reason' => 'Missing access token in Google response',
            ));
            return false;
        }

        return $data;
    }

    public function fetchUserInfo($accessToken)
    {
        $accessToken = trim((string) $accessToken);
        if ($accessToken === '') {
            $this->logError('Missing access token', array('action' => 'fetch_user_info'));
            return false;
        }

        $response = $this->curlRequest($this->userinfoEndpoint, 'GET', array(
            'Authorization: Bearer ' . $accessToken,
            'Accept: application/json',
        ));

        if ($response === false) {
            $this->logError('Failed to retrieve Google profile', array('action' => 'fetch_user_info'));
            return false;
        }

        $data = $this->decodeJsonResponse($response['body'], 'Failed to retrieve Google profile');
        if ($data === false) {
            return false;
        }

        if (isset($data['error'])) {
            $this->logError('Google API error response', array(
                'action' => 'fetch_user_info',
                'error' => isset($data['error']) ? $data['error'] : '',
                'error_description' => isset($data['error_description']) ? $data['error_description'] : '',
                'http_status' => $response['status'],
            ));
            return false;
        }

        return $data;
    }

    public function verifyIdToken($idToken)
    {
        if (!$this->isVerificationConfigured()) {
            $this->logError('Missing client ID', array('action' => 'verify_id_token'));
            return false;
        }

        $idToken = trim((string) $idToken);
        if ($idToken === '') {
            $this->logError('Invalid Google token', array('action' => 'verify_id_token', 'reason' => 'Empty token'));
            return false;
        }

        $url = $this->tokenInfoEndpoint . '?id_token=' . rawurlencode($idToken);
        $response = $this->curlRequest($url, 'GET', array('Accept: application/json'));
        if ($response === false) {
            $this->logError('Invalid Google token', array('action' => 'verify_id_token'));
            return false;
        }

        $data = $this->decodeJsonResponse($response['body'], 'Invalid Google token');
        if ($data === false) {
            return false;
        }

        if (isset($data['error'])) {
            $this->logError('Invalid Google token', array(
                'action' => 'verify_id_token',
                'error' => isset($data['error']) ? $data['error'] : '',
                'error_description' => isset($data['error_description']) ? $data['error_description'] : '',
                'http_status' => $response['status'],
            ));
            return false;
        }

        if (isset($data['aud']) && $data['aud'] !== $this->clientId) {
            $this->logError('Invalid Google token', array(
                'action' => 'verify_id_token',
                'reason' => 'Audience mismatch',
                'expected_aud' => $this->clientId,
                'received_aud' => $data['aud'],
            ));
            return false;
        }

        if (isset($data['iss']) && $data['iss'] !== 'https://accounts.google.com' && $data['iss'] !== 'accounts.google.com') {
            $this->logError('Invalid Google token', array(
                'action' => 'verify_id_token',
                'reason' => 'Issuer mismatch',
                'received_iss' => $data['iss'],
            ));
            return false;
        }

        return $data;
    }

    public function verifyAccessToken($accessToken)
    {
        if (!$this->isVerificationConfigured()) {
            $this->logError('Missing client ID', array('action' => 'verify_access_token'));
            return false;
        }

        $accessToken = trim((string) $accessToken);
        if ($accessToken === '') {
            $this->logError('Invalid Google token', array('action' => 'verify_access_token', 'reason' => 'Empty token'));
            return false;
        }

        $url = $this->tokenInfoEndpoint . '?access_token=' . rawurlencode($accessToken);
        $response = $this->curlRequest($url, 'GET', array('Accept: application/json'));
        if ($response === false) {
            $this->logError('Invalid Google token', array('action' => 'verify_access_token'));
            return false;
        }

        $data = $this->decodeJsonResponse($response['body'], 'Invalid Google token');
        if ($data === false) {
            return false;
        }

        if (isset($data['error'])) {
            $this->logError('Invalid Google token', array(
                'action' => 'verify_access_token',
                'error' => isset($data['error']) ? $data['error'] : '',
                'error_description' => isset($data['error_description']) ? $data['error_description'] : '',
                'http_status' => $response['status'],
            ));
            return false;
        }

        if (isset($data['audience']) && $data['audience'] !== $this->clientId) {
            $this->logError('Invalid Google token', array(
                'action' => 'verify_access_token',
                'reason' => 'Audience mismatch',
                'expected_aud' => $this->clientId,
                'received_aud' => $data['audience'],
            ));
            return false;
        }

        return $data;
    }

    private function isLoginConfigured()
    {
        return !$this->isPlaceholder($this->clientId) && !$this->isPlaceholder($this->clientSecret) && !$this->isPlaceholder($this->redirectUri);
    }

    private function isVerificationConfigured()
    {
        return !$this->isPlaceholder($this->clientId);
    }

    private function isPlaceholder($value)
    {
        $value = trim((string) $value);
        if ($value === '') {
            return true;
        }

        return strpos($value, 'YOUR_GOOGLE_') === 0 || strpos($value, 'YOUR_') === 0;
    }

    private function curlRequest($url, $method, array $headers = array(), $body = null)
    {
        if (!function_exists('curl_init')) {
            $this->logError('cURL error', array(
                'action' => 'curl_request',
                'reason' => 'cURL extension is not available',
                'url' => $url,
            ));
            return false;
        }

        $ch = curl_init();
        if ($ch === false) {
            $this->logError('cURL error', array(
                'action' => 'curl_request',
                'reason' => 'Unable to initialize cURL',
                'url' => $url,
            ));
            return false;
        }

        $method = strtoupper($method);
        $options = array(
            CURLOPT_URL => $url,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_HEADER => false,
            CURLOPT_FOLLOWLOCATION => true,
            CURLOPT_CONNECTTIMEOUT => 15,
            CURLOPT_TIMEOUT => 30,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
        );

        if (!empty($headers)) {
            $options[CURLOPT_HTTPHEADER] = $headers;
        }

        if ($method === 'POST') {
            $options[CURLOPT_POST] = true;
            if ($body !== null) {
                $options[CURLOPT_POSTFIELDS] = $body;
            }
        }

        curl_setopt_array($ch, $options);
        $responseBody = curl_exec($ch);
        $curlError = curl_error($ch);
        $httpStatus = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
        curl_close($ch);

        if ($responseBody === false) {
            $this->logError('cURL error', array(
                'action' => 'curl_request',
                'url' => $url,
                'curl_error' => $curlError,
            ));
            return false;
        }

        if ($httpStatus >= 400) {
            $this->logError('Google API error response', array(
                'action' => 'curl_request',
                'url' => $url,
                'http_status' => $httpStatus,
                'body' => $this->truncate($responseBody),
            ));
        }

        return array(
            'status' => $httpStatus,
            'body' => $responseBody,
        );
    }

    private function decodeJsonResponse($json, $fallbackMessage)
    {
        $data = json_decode($json, true);
        if ($data === null && json_last_error() !== JSON_ERROR_NONE) {
            $this->logError($fallbackMessage, array(
                'action' => 'decode_json',
                'json_error' => json_last_error_msg(),
                'body' => $this->truncate($json),
            ));
            return false;
        }

        return $data;
    }

    private function truncate($value, $limit = 800)
    {
        $value = (string) $value;
        if (strlen($value) <= $limit) {
            return $value;
        }

        return substr($value, 0, $limit) . '...';
    }

    private function logError($message, array $context = array())
    {
        $this->lastError = $message;

        if ($this->logPath === '') {
            return;
        }

        $logDir = dirname($this->logPath);
        if (!is_dir($logDir)) {
            @mkdir($logDir, 0777, true);
        }

        $line = date('Y-m-d H:i:s') . ' ' . $message;
        if (!empty($context)) {
            $line .= ' ' . json_encode($context);
        }
        $line .= PHP_EOL;

        @file_put_contents($this->logPath, $line, FILE_APPEND);
    }
}


