<?php

declare(strict_types=1);

return [

    /*
    |--------------------------------------------------------------------------
    | OpenID Connect Identity Provider (Issuer)
    |--------------------------------------------------------------------------
    |
    | The base URL of your OIDC Identity Provider (IdP) without a trailing
    | slash. Laracloak uses this value to fetch discovery metadata from
    | `/.well-known/openid-configuration` and validate ID token issuers.
    |
    */

    'issuer' => env(
        'LARACLOAK_ISSUER',
        'http://localhost:8000',
    ),

    /*
    |--------------------------------------------------------------------------
    | OAuth / OIDC Client Credentials
    |--------------------------------------------------------------------------
    |
    | The client identifier and secret issued to this application (Relying
    | Party) by your Identity Provider. Leave `secret` null only if your
    | client is configured as a public PKCE-only client on the IdP.
    |
    */

    'client' => [
        'id' => env('LARACLOAK_CLIENT_ID'),
        'secret' => env('LARACLOAK_CLIENT_SECRET'),
    ],

    /*
    |--------------------------------------------------------------------------
    | Authentication Redirect URI
    |--------------------------------------------------------------------------
    |
    | The callback URL registered on your Identity Provider where users are
    | redirected back after authenticating. Must match the registered URI
    | on the IdP character-for-character.
    |
    */

    'redirect' => [
        'login' => env(
            'LARACLOAK_REDIRECT_URI',
            'http://localhost:8001/auth/callback',
        ),
    ],

    /*
    |--------------------------------------------------------------------------
    | Token Endpoint Authentication Method
    |--------------------------------------------------------------------------
    |
    | Defines how this client authenticates against the IdP token endpoint.
    |
    | Supported: "client_secret_post", "client_secret_basic", "none"
    |
    */

    'authentication' => [
        'method' => env(
            'LARACLOAK_AUTHENTICATION_METHOD',
            'client_secret_post',
        ),
    ],

    /*
    |--------------------------------------------------------------------------
    | Requested OIDC Scopes
    |--------------------------------------------------------------------------
    |
    | The scopes requested during authorization. The `openid` scope is
    | required for OIDC flows; `profile` and `email` retrieve standard
    | user claims from the ID token and UserInfo endpoint.
    |
    */

    'scopes' => [
        'openid',
        'profile',
        'email',
    ],

    /*
    |--------------------------------------------------------------------------
    | Discovery & JWKS Cache TTL
    |--------------------------------------------------------------------------
    |
    | Time-to-live (in seconds) for caching the OIDC discovery document
    | and JSON Web Key Set (JWKS) fetched from the Identity Provider.
    |
    */

    'cache' => [
        'ttl' => env(
            'LARACLOAK_CACHE_TTL',
            3600,
        ),
    ],

    /*
    |--------------------------------------------------------------------------
    | Back-Channel Logout Revocation TTL
    |--------------------------------------------------------------------------
    |
    | How long (in seconds) revoked session IDs (`sid`) and subjects (`sub`)
    | are retained in cache after receiving a back-channel logout event.
    | Should be at least as long as your maximum session lifetime.
    |
    */

    'revocation' => [
        'ttl' => env(
            'LARACLOAK_REVOCATION_TTL',
            86400,
        ),
    ],

    /*
    |--------------------------------------------------------------------------
    | UserInfo Synchronization Interval
    |--------------------------------------------------------------------------
    |
    | Time-to-live (in seconds) before cached user profile claims in the
    | session are considered stale and refreshed via the IdP UserInfo
    | endpoint on subsequent authenticated requests.
    |
    */

    'identity' => [
        'ttl' => env(
            'LARACLOAK_IDENTITY_TTL',
            30,
        ),
    ],

    /*
    |--------------------------------------------------------------------------
    | JWT Clock Skew Leeway
    |--------------------------------------------------------------------------
    |
    | Grace window (in seconds) applied when validating JWT `exp`, `nbf`,
    | and `iat` timestamps to account for minor clock drift between your
    | application server and the Identity Provider.
    |
    */

    'jwt' => [
        'leeway' => (int) env(
            'LARACLOAK_JWT_LEEWAY',
            5,
        ),
    ],

    /*
    |--------------------------------------------------------------------------
    | Token Refresh Concurrency Lock
    |--------------------------------------------------------------------------
    |
    | Prevents race conditions when multiple concurrent requests attempt to
    | refresh an expired access token for the same session simultaneously.
    | `seconds` sets lock expiration; `block` sets max wait time (seconds).
    |
    */

    'lock' => [
        'seconds' => env(
            'LARACLOAK_LOCK_SECONDS',
            20,
        ),

        'block' => env(
            'LARACLOAK_LOCK_BLOCK',
            5,
        ),
    ],

    /*
    |--------------------------------------------------------------------------
    | Outbound HTTP Client Timeouts
    |--------------------------------------------------------------------------
    |
    | Maximum request and connection timeouts (in seconds) for server-to-server
    | OIDC calls (discovery, JWKS, token exchange/refresh, and userinfo).
    |
    */

    'http' => [
        'timeout' => env(
            'LARACLOAK_HTTP_TIMEOUT',
            10,
        ),

        'connect_timeout' => env(
            'LARACLOAK_HTTP_CONNECT_TIMEOUT',
            5,
        ),
    ],

    /*
    |--------------------------------------------------------------------------
    | Local User Model & Provisioning
    |--------------------------------------------------------------------------
    |
    | Configure the Eloquent model used to represent authenticated users,
    | whether new local user records should be auto-provisioned on login,
    | and whether unverified emails from the IdP should overwrite local ones.
    |
    */

    'user' => [
        'model' => env(
            'LARACLOAK_USER_MODEL',
            'App\\Models\\User',
        ),

        'provision' => env(
            'LARACLOAK_USER_PROVISION',
            true,
        ),

        'sync_unverified_email' => env(
            'LARACLOAK_SYNC_UNVERIFIED_EMAIL',
            true,
        ),
    ],

    /*
    |--------------------------------------------------------------------------
    | Session Storage Keys & Lifetime
    |--------------------------------------------------------------------------
    |
    | Session keys used to store transient OIDC login state, tokens, user
    | claims, and session identifiers (`sid`). `max_lifetime` enforces an
    | absolute cap (in seconds) on an OIDC session before forcing re-login
    | (set to 0 to disable the absolute cap).
    |
    */

    'session' => [
        'flow' => 'laracloak.flow',
        'token' => 'laracloak.token',
        'user' => 'laracloak.user',
        'identity_at' => 'laracloak.identity_at',
        'sid' => 'laracloak.sid',
        'max_lifetime' => env(
            'LARACLOAK_SESSION_MAX_LIFETIME',
            3600,
        ),
    ],

    /*
    |--------------------------------------------------------------------------
    | RP-Initiated Logout Configuration
    |--------------------------------------------------------------------------
    |
    | `logout_endpoint` is used as a fallback if the IdP discovery document
    | does not advertise an `end_session_endpoint`. `post_logout_redirect_uri`
    | specifies where the IdP should redirect the user after logout completes.
    |
    */

    'logout_endpoint' => env(
        'LARACLOAK_LOGOUT_ENDPOINT',
        'http://localhost:8000/oidc/logout',
    ),

    'post_logout_redirect_uri' => env(
        'LARACLOAK_POST_LOGOUT_REDIRECT_URI',
        'http://localhost:8001/',
    ),
];
