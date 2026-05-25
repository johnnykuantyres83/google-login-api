# Google Login API Demo

This project is a small PHP 5.6-compatible Google login demo that uses plain cURL instead of the full Google PHP client library.

## What is included

- Server-side Google OAuth login flow
- Frontend Google Identity Services token verification endpoint
- cURL-based token exchange and Google profile retrieval
- Error logging to `logs/google-login.log`

## File layout

- `config/bootstrap.php`
- `public/google-login.php`
- `public/google-callback.php`
- `public/js-login-demo.html`
- `public/verify-google-token.php`
- `src/GoogleOAuthClient.php`

## Setup

1. Create a Google Cloud project at https://console.cloud.google.com/.
2. Configure the OAuth consent screen.
3. Create an OAuth Client ID for a Web Application.
4. Add the redirect URI:

   `http://localhost/google-login-api/public/google-callback.php`

5. Copy your Client ID and Client Secret into one of these places:
   - Environment variables: `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `GOOGLE_REDIRECT_URI`
   - Or a local override file: `config/bootstrap.local.php`

6. Make sure the Client Secret stays on the server only.
7. Do not commit real credentials to Git.

## How the server-side flow works

- Open `public/google-login.php`
- The script redirects the user to Google
- Google redirects back to `public/google-callback.php`
- The callback exchanges the authorization code using cURL
- The callback calls Google userinfo using the access token
- The callback returns JSON with the Google profile data

## How the JavaScript flow works

- Open `public/js-login-demo.html` through your web server
- Replace `YOUR_GOOGLE_CLIENT_ID` in the HTML before testing
- The Google Identity Services button returns a credential token in the browser
- The browser posts the token to `public/verify-google-token.php`
- PHP verifies the token using a Google cURL request
- The endpoint returns profile JSON

## Logging

Failed requests are written to:

`logs/google-login.log`

The public response is intentionally generic:

```json
{
  "success": false,
  "message": "Google login failed. Please try again."
}
```

## Notes

- Use HTTPS in production.
- Keep `state` validation enabled for the server-side OAuth flow.
- Escape any profile output before rendering it in HTML.
- The code is kept compatible with PHP 5.6 syntax.

## Quick test

If you are using XAMPP on localhost, open:

- `http://localhost/google-login-api/public/google-login.php`
- `http://localhost/google-login-api/public/js-login-demo.html`

If you use a different web root, update the redirect URI in `config/bootstrap.php` or `config/bootstrap.local.php`.
