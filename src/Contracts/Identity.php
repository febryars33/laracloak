<?php

declare(strict_types=1);

namespace Snairbef\Laracloak\Contracts;

use Snairbef\Laracloak\Exceptions\AuthenticationException;

interface Identity
{
    /**
     * Return cached/session identity attributes without forcing network sync.
     *
     * @return array<string, mixed>|null
     */
    public function current(): ?array;

    /**
     * Return current identity attributes, refreshing from IdP when stale.
     *
     * @return array<string, mixed>|null
     *
     * @throws AuthenticationException
     */
    public function resolve(): ?array;

    public function clear(): void;
}
