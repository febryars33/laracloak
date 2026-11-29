<?php

declare(strict_types=1);

namespace Snairbef\Laracloak\Services;

use Snairbef\Laracloak\Contracts\Discovery as DiscoveryContract;
use Snairbef\Laracloak\Contracts\Userinfo as Contract;
use Snairbef\Laracloak\Exceptions\AuthenticationException;
use Snairbef\Laracloak\Http\Client;

final class Userinfo implements Contract
{
    public function __construct(
        private readonly Client $client,
        private readonly DiscoveryContract $discovery,
    ) {}

    /**
     * @return array<string, mixed>
     */
    public function fetch(
        string $accessToken,
        ?string $expectedSubject = null,
    ): array {
        if (trim($accessToken) === '') {
            throw new AuthenticationException('OIDC access token is missing.');
        }

        $profile = $this->client
            ->bearer(
                $this->discovery->endpoint('userinfo_endpoint'),
                $accessToken,
            )
            ->json();

        if (! is_array($profile)) {
            throw new AuthenticationException('Invalid OIDC userinfo response.');
        }

        $subject = $profile['sub'] ?? null;

        if (! is_string($subject) || trim($subject) === '') {
            throw new AuthenticationException('OIDC userinfo subject is missing.');
        }

        if (
            $expectedSubject !== null
            && $expectedSubject !== ''
            && ! hash_equals($expectedSubject, $subject)
        ) {
            throw new AuthenticationException('OIDC userinfo subject mismatch.');
        }

        return $profile;
    }
}
