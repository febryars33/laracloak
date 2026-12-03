<?php

use Illuminate\Http\Request;
use Illuminate\Session\ArraySessionHandler;
use Illuminate\Session\Store;
use Snairbef\Laracloak\Contracts\Discovery;
use Snairbef\Laracloak\Contracts\Identity;
use Snairbef\Laracloak\Contracts\Jwt;
use Snairbef\Laracloak\Contracts\Pkce;
use Snairbef\Laracloak\Contracts\Revocation;
use Snairbef\Laracloak\Contracts\State;
use Snairbef\Laracloak\Contracts\Token;
use Snairbef\Laracloak\Contracts\Userinfo;
use Snairbef\Laracloak\Exceptions\AuthenticationException;
use Snairbef\Laracloak\Services\Oidc;

function oidcRequest(): Request
{
    $request = Request::create('/');

    $session = new Store(
        'test',
        new ArraySessionHandler(3600),
    );

    $session->start();

    $request->setLaravelSession($session);

    return $request;
}

function oidcService(
    ?Discovery $discovery = null,
    ?Token $token = null,
    ?Userinfo $userinfo = null,
    ?Jwt $jwt = null,
    ?Identity $identity = null,
    ?State $state = null,
    ?Pkce $pkce = null,
    ?Revocation $revocation = null,
): Oidc {
    return new Oidc(
        $discovery ?? Mockery::mock(Discovery::class),
        $token ?? Mockery::mock(Token::class),
        $userinfo ?? Mockery::mock(Userinfo::class),
        $jwt ?? Mockery::mock(Jwt::class),
        $identity ?? Mockery::mock(Identity::class),
        $state ?? Mockery::mock(State::class),
        $pkce ?? Mockery::mock(Pkce::class),
        $revocation ?? Mockery::mock(Revocation::class),
    );
}

it('stores login flow in session', function () {
    $request = oidcRequest();

    $state = Mockery::mock(State::class);
    $pkce = Mockery::mock(Pkce::class);
    $discovery = Mockery::mock(Discovery::class);

    $state
        ->shouldReceive('generate')
        ->twice()
        ->andReturn(
            'state-value',
            'nonce-value',
        );

    $pkce
        ->shouldReceive('generate')
        ->once()
        ->andReturn('verifier');

    $pkce
        ->shouldReceive('challenge')
        ->once()
        ->with('verifier')
        ->andReturn('challenge');

    $discovery
        ->shouldReceive('endpoint')
        ->once()
        ->with('authorization_endpoint')
        ->andReturn(
            'http://localhost/oauth/authorize',
        );

    $response = oidcService(
        discovery: $discovery,
        state: $state,
        pkce: $pkce,
    )->login($request);

    expect($response->getTargetUrl())
        ->toContain(
            'http://localhost/oauth/authorize?',
        );

    expect($request->session()->get('laracloak.flow'))
        ->toMatchArray([
            'state' => 'state-value',
            'nonce' => 'nonce-value',
            'verifier' => 'verifier',
        ]);
});

it('rejects a missing authorization code', function () {
    $request = oidcRequest();

    $request->query->set('state', 'expected');

    $request->session()->put(
        'laracloak.flow',
        [
            'state' => 'expected',
            'nonce' => 'nonce',
            'verifier' => 'verifier',
        ],
    );

    oidcService()->callback($request);
})->throws(
    AuthenticationException::class,
    'OIDC authorization code is missing.',
);

it('rejects an OIDC error callback', function () {
    $request = oidcRequest();

    $request->session()->put(
        'laracloak.flow',
        [
            'state' => 'expected',
            'nonce' => 'nonce',
            'verifier' => 'verifier',
        ],
    );

    $request->query->set('state', 'expected');
    $request->query->set(
        'error',
        'access_denied',
    );

    oidcService()->callback($request);
})->throws(
    AuthenticationException::class,
    'OIDC authentication failed [access_denied].',
);

it('revokes the subject during back-channel logout', function () {
    $jwt = Mockery::mock(Jwt::class);
    $revocation = Mockery::mock(Revocation::class);

    $jwt
        ->shouldReceive('validateLogoutToken')
        ->once()
        ->with('logout-token')
        ->andReturn([
            'sub' => 'subject-123',
        ]);

    $revocation
        ->shouldReceive('markRevoked')
        ->once()
        ->with('subject-123');

    $revocation
        ->shouldReceive('markRevoked')
        ->once()
        ->with('legacy:subject-123');

    oidcService(
        jwt: $jwt,
        revocation: $revocation,
    )->backchannel('logout-token');
});

it('revokes the sid during back-channel logout', function () {
    $jwt = Mockery::mock(Jwt::class);
    $revocation = Mockery::mock(Revocation::class);

    $jwt
        ->shouldReceive('validateLogoutToken')
        ->once()
        ->with('logout-token')
        ->andReturn([
            'sub' => 'subject-123',
            'sid' => 'session-device-1',
        ]);

    $revocation
        ->shouldReceive('markRevoked')
        ->once()
        ->with('session-device-1');

    $revocation
        ->shouldReceive('markRevoked')
        ->once()
        ->with('subject-123');

    $revocation
        ->shouldReceive('markRevoked')
        ->once()
        ->with('legacy:subject-123');

    oidcService(
        jwt: $jwt,
        revocation: $revocation,
    )->backchannel('logout-token');
});

it('revokes only the sid during back-channel logout when sub is missing', function () {
    $jwt = Mockery::mock(Jwt::class);
    $revocation = Mockery::mock(Revocation::class);

    $jwt
        ->shouldReceive('validateLogoutToken')
        ->once()
        ->with('logout-token')
        ->andReturn([
            'sid' => 'session-device-1',
        ]);

    $revocation
        ->shouldReceive('markRevoked')
        ->once()
        ->with('session-device-1');

    oidcService(
        jwt: $jwt,
        revocation: $revocation,
    )->backchannel('logout-token');
});

it('rejects an invalid back-channel logout token', function () {
    oidcService()->backchannel(null);
})->throws(
    AuthenticationException::class,
    'OIDC logout token is missing.',
);

it('restarts login once when callback state is invalid', function () {
    $request = oidcRequest();

    $request->query->set('state', 'wrong');
    $request->query->set('code', 'code');

    $request->session()->put('laracloak.flow', [
        'id' => 'flow-old',
        'state' => 'expected',
        'nonce' => 'nonce',
        'verifier' => 'verifier',
    ]);

    config()->set('laracloak.client.id', 'test-client');
    config()->set('laracloak.redirect.login', 'http://localhost/auth/callback');
    config()->set('laracloak.scopes', ['openid', 'profile', 'email']);

    $state = Mockery::mock(State::class);
    $pkce = Mockery::mock(Pkce::class);
    $discovery = Mockery::mock(Discovery::class);

    $state->shouldReceive('generate')
        ->twice()
        ->andReturn('new-state', 'new-nonce');

    $pkce->shouldReceive('generate')
        ->once()
        ->andReturn('new-verifier');

    $pkce->shouldReceive('challenge')
        ->once()
        ->with('new-verifier')
        ->andReturn('new-challenge');

    $discovery->shouldReceive('endpoint')
        ->once()
        ->with('authorization_endpoint')
        ->andReturn('http://localhost/oauth/authorize');

    $response = oidcService(
        discovery: $discovery,
        state: $state,
        pkce: $pkce,
    )->callback($request);

    expect($response->getTargetUrl())
        ->toContain('http://localhost/oauth/authorize?')
        ->and($request->session()->get('laracloak.callback_retried'))
        ->toBeTrue()
        ->and($request->session()->get('laracloak.flow'))
        ->toMatchArray([
            'state' => 'new-state',
            'nonce' => 'new-nonce',
            'verifier' => 'new-verifier',
        ]);
});

it('redirects to home if callback state is still invalid after retry', function () {
    $request = oidcRequest();

    $request->query->set('state', 'wrong');
    $request->query->set('code', 'code');

    $request->session()->put('laracloak.flow', [
        'id' => 'flow-retry',
        'state' => 'expected',
        'nonce' => 'nonce',
        'verifier' => 'verifier',
    ]);
    $request->session()->put('laracloak.callback_retried', true);

    $response = oidcService()->callback($request);

    expect($response->getTargetUrl())
        ->toBe('http://localhost')
        ->and($request->session()->has('laracloak.callback_retried'))
        ->toBeFalse()
        ->and($request->session()->has('laracloak.flow'))
        ->toBeFalse();
});
