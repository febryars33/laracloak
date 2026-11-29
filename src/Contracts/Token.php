<?php

declare(strict_types=1);

namespace Snairbef\Laracloak\Contracts;

use Snairbef\Laracloak\Exceptions\AuthenticationException;

interface Token
{
    /**
     * Exchange an authorization code with PKCE verifier for token set.
     *
     * @return array<string, mixed>
     *
     * @throws AuthenticationException
     */
    public function exchangeCode(
        string $code,
        string $verifier,
    ): array;

    /**
     * Refresh tokens using a refresh token.
     *
     * @return array<string, mixed>
     *
     * @throws AuthenticationException
     */
    public function refreshTokens(string $refreshToken): array;

    /**
     * Resolve a valid access token for the active session, or null if unavailable/expired.
     *
     * @throws AuthenticationException
     */
    public function resolveAccessToken(): ?string;
}
