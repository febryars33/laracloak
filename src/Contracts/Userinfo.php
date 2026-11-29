<?php

declare(strict_types=1);

namespace Snairbef\Laracloak\Contracts;

use Snairbef\Laracloak\Exceptions\AuthenticationException;

interface Userinfo
{
    /**
     * Fetch user claims from the OIDC UserInfo endpoint and optionally verify subject.
     *
     * @return array<string, mixed>
     *
     * @throws AuthenticationException
     */
    public function fetch(
        string $accessToken,
        ?string $expectedSubject = null,
    ): array;
}
