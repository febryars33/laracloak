<?php

declare(strict_types=1);

namespace Snairbef\Laracloak\Contracts;

use Snairbef\Laracloak\Exceptions\AuthenticationException;

interface Jwt
{
    /**
     * Validate an OIDC ID token and return its claims.
     *
     * @return array<string, mixed>
     *
     * @throws AuthenticationException
     */
    public function validateIdToken(
        string $token,
        ?string $expectedNonce = null,
    ): array;

    /**
     * Validate an OIDC Back-Channel Logout token and return its claims.
     *
     * @return array<string, mixed>
     *
     * @throws AuthenticationException
     */
    public function validateLogoutToken(string $token): array;
}
