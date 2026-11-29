<?php

use Illuminate\Session\ArraySessionHandler;
use Illuminate\Session\Store;
use Illuminate\Support\Facades\Http;
use Snairbef\Laracloak\Contracts\Jwt as JwtContract;
use Snairbef\Laracloak\Http\Client;
use Snairbef\Laracloak\Services\Discovery;
use Snairbef\Laracloak\Services\Token;

function tokenSession(): Store
{
    $session = new Store(
        'test',
        new ArraySessionHandler(3600),
    );

    $session->start();

    return $session;
}

function makeTokenService(
    ?Store $session = null,
    ?JwtContract $jwt = null,
): Token {
    return new Token(
        new Client,
        app(Discovery::class),
        $jwt ?? Mockery::mock(JwtContract::class),
        $session ?? tokenSession(),
    );
}

it('exchanges an authorization code', function () {
    Http::fake([
        'http://localhost:8000/.well-known/openid-configuration' => Http::response([
            'issuer' => 'http://localhost:8000',
            'token_endpoint' => 'http://localhost:8000/oauth/token',
        ]),

        'http://localhost:8000/oauth/token' => Http::response([
            'access_token' => 'access-token',
            'refresh_token' => 'refresh-token',
            'expires_in' => 3600,
            'token_type' => 'Bearer',
        ]),
    ]);

    $tokens = makeTokenService()->exchangeCode(
        'authorization-code',
        'verifier',
    );

    expect($tokens)
        ->toHaveKey('access_token', 'access-token')
        ->toHaveKey('refresh_token', 'refresh-token')
        ->toHaveKey('created_at');
});

it('refreshes a token', function () {
    Http::fake([
        'http://localhost:8000/.well-known/openid-configuration' => Http::response([
            'issuer' => 'http://localhost:8000',
            'token_endpoint' => 'http://localhost:8000/oauth/token',
        ]),

        'http://localhost:8000/oauth/token' => Http::response([
            'access_token' => 'new-access-token',
            'expires_in' => 3600,
        ]),
    ]);

    $tokens = makeTokenService()->refreshTokens('refresh-token');

    expect($tokens['access_token'])
        ->toBe('new-access-token')
        ->and($tokens['refresh_token'])
        ->toBe('refresh-token');
});

it('returns an unexpired access token', function () {
    $session = tokenSession();

    $session->put(
        'laracloak.token',
        [
            'access_token' => 'access-token',
            'refresh_token' => 'refresh-token',
            'created_at' => now()->timestamp,
            'expires_in' => 3600,
        ],
    );

    expect(makeTokenService(session: $session)->resolveAccessToken())
        ->toBe('access-token');
});

it('returns null without tokens', function () {
    expect(makeTokenService()->resolveAccessToken())
        ->toBeNull();
});

it('clears session when access token is missing', function () {
    $session = tokenSession();

    $session->put(
        'laracloak.token',
        [
            'refresh_token' => 'refresh-token',
            'created_at' => now()->timestamp,
            'expires_in' => 3600,
        ],
    );

    $result = makeTokenService(session: $session)->resolveAccessToken();

    expect($result)->toBeNull();
    expect($session->has('laracloak.token'))->toBeFalse();
});

it('clears session when refresh response has no access token', function () {
    Http::fake([
        'http://localhost:8000/.well-known/openid-configuration' => Http::response([
            'issuer' => 'http://localhost:8000',
            'token_endpoint' => 'http://localhost:8000/oauth/token',
        ]),

        'http://localhost:8000/oauth/token' => Http::response([
            'expires_in' => 3600,
        ]),
    ]);

    $session = tokenSession();

    $session->put(
        'laracloak.token',
        [
            'access_token' => 'old',
            'refresh_token' => 'refresh-token',
            'created_at' => now()->subHours(2)->timestamp,
            'expires_in' => 60,
            'session_started_at' => now()->subMinutes(10)->timestamp,
        ],
    );

    $result = makeTokenService(session: $session)->resolveAccessToken();

    expect($result)->toBeNull();
    expect($session->has('laracloak.token'))->toBeFalse();
});
