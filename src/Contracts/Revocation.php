<?php

declare(strict_types=1);

namespace Snairbef\Laracloak\Contracts;

interface Revocation
{
    public function markRevoked(
        string $id,
        ?int $ttlSeconds = null,
    ): void;

    public function isRevoked(string $id): bool;

    public function clear(string $id): void;
}
