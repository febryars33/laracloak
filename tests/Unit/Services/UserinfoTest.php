<?php

use Illuminate\Support\Facades\Http;
use Snairbef\Laracloak\Exceptions\AuthenticationException;
use Snairbef\Laracloak\Services\Userinfo;

it('retrieves userinfo', function () {
    Http::fake([
        'http://localhost:8000/.well-known/openid-configuration' => Http::response([
            'issuer' => 'http://localhost:8000',
            'userinfo_endpoint' => 'http://localhost:8000/oauth/userinfo',
        ]),

        'http://localhost:8000/oauth/userinfo' => Http::response([
            'sub' => 'subject-123',
            'name' => 'Febry',
            'email' => 'febry@example.com',
        ]),
    ]);

    $userinfo = app(Userinfo::class);

    expect($userinfo->fetch('access-token'))
        ->toMatchArray([
            'sub' => 'subject-123',
            'name' => 'Febry',
        ]);
});

it('rejects an empty access token', function () {
    app(Userinfo::class)->fetch('');
})->throws(
    AuthenticationException::class,
    'OIDC access token is missing.',
);

it('rejects invalid userinfo responses', function () {
    Http::fake([
        'http://localhost:8000/.well-known/openid-configuration' => Http::response([
            'issuer' => 'http://localhost:8000',
            'userinfo_endpoint' => 'http://localhost:8000/oauth/userinfo',
        ]),

        'http://localhost:8000/oauth/userinfo' => Http::response('invalid'),
    ]);

    app(Userinfo::class)->fetch('access-token');
})->throws(
    AuthenticationException::class,
    'Invalid OIDC userinfo response.',
);
