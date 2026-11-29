<?php

declare(strict_types=1);

namespace Snairbef\Laracloak\Services;

use Illuminate\Support\Facades\Cache;
use Snairbef\Laracloak\Contracts\Revocation as Contract;

final class Revocation implements Contract
{
    private const DEFAULT_TTL_SECONDS = 86400;

    public function markRevoked(
        string $id,
        ?int $ttlSeconds = null,
    ): void {
        if (trim($id) === '') {
            return;
        }

        $ttl = max(
            1,
            $ttlSeconds ?? (int) config('laracloak.revocation.ttl', self::DEFAULT_TTL_SECONDS),
        );

        Cache::put(
            $this->cacheKey($id),
            now()->timestamp,
            now()->addSeconds($ttl),
        );
    }

    public function isRevoked(string $id): bool
    {
        if (trim($id) === '') {
            return false;
        }

        return Cache::has($this->cacheKey($id));
    }

    public function clear(string $id): void
    {
        if (trim($id) === '') {
            return;
        }

        Cache::forget($this->cacheKey($id));
    }

    private function cacheKey(string $id): string
    {
        return 'laracloak.logout.'.sha1(trim($id));
    }
}
