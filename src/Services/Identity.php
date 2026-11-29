<?php

declare(strict_types=1);

namespace Snairbef\Laracloak\Services;

use Illuminate\Session\Store;
use Illuminate\Support\Facades\Log;
use Snairbef\Laracloak\Contracts\Identity as Contract;
use Snairbef\Laracloak\Contracts\Token as TokenContract;
use Snairbef\Laracloak\Contracts\Userinfo as UserinfoContract;
use Snairbef\Laracloak\Exceptions\AuthenticationException;
use Snairbef\Laracloak\Exceptions\ConfigurationException;
use Snairbef\Laracloak\Exceptions\HttpException;

final class Identity implements Contract
{
    public function __construct(
        private readonly Store $session,
        private readonly UserinfoContract $userinfo,
        private readonly TokenContract $token,
    ) {}

    /**
     * @return array<string, mixed>|null
     */
    public function current(): ?array
    {
        $user = $this->session->get($this->sessionKey('user'));

        return is_array($user) ? $user : null;
    }

    /**
     * @return array<string, mixed>|null
     */
    public function resolve(): ?array
    {
        $current = $this->current();

        if ($current === null) {
            return null;
        }

        if (! $this->isStale()) {
            return $current;
        }

        try {
            $accessToken = $this->token->resolveAccessToken();
        } catch (HttpException $e) {
            if ($e->unauthenticated()) {
                Log::info('Laracloak token rejected during identity sync, clearing session.', [
                    'status' => $e->getStatusCode(),
                ]);
                $this->clearAllSession();

                return null;
            }

            throw $e;
        }

        if ($accessToken === null) {
            $this->clear();

            return null;
        }

        $expectedSubject = is_string($current['sub'] ?? null) && $current['sub'] !== ''
            ? $current['sub']
            : null;

        try {
            $profile = $this->userinfo->fetch($accessToken, $expectedSubject);
        } catch (HttpException $e) {
            if ($e->unauthenticated()) {
                Log::info('Laracloak userinfo rejected token, clearing session.', [
                    'status' => $e->getStatusCode(),
                ]);
                $this->clearAllSession();

                return null;
            }

            throw $e;
        }

        $this->assertSubjectMatch($current, $profile);
        $this->persist($profile);

        return $profile;
    }

    public function clear(): void
    {
        $this->session->forget([
            $this->sessionKey('user'),
            $this->sessionKey('identity_at'),
        ]);
    }

    private function clearAllSession(): void
    {
        $this->session->forget([
            $this->sessionKey('user'),
            $this->sessionKey('identity_at'),
            $this->sessionKey('token'),
            $this->sessionKey('sid'),
        ]);
        $this->session->save();
    }

    private function isStale(): bool
    {
        $syncedAt = $this->session->get($this->sessionKey('identity_at'));

        if (! is_numeric($syncedAt)) {
            return true;
        }

        $ttl = max(1, (int) config('laracloak.identity.ttl', 30));

        return (now()->timestamp - (int) $syncedAt) >= $ttl;
    }

    /**
     * @param  array<string, mixed>  $current
     * @param  array<string, mixed>  $profile
     */
    private function assertSubjectMatch(
        array $current,
        array $profile,
    ): void {
        $expected = $current['sub'] ?? null;
        $actual = $profile['sub'] ?? null;

        if (
            ! is_string($expected)
            || ! is_string($actual)
            || $expected === ''
            || $actual === ''
            || ! hash_equals($expected, $actual)
        ) {
            throw new AuthenticationException('OIDC subject mismatch.');
        }
    }

    /**
     * @param  array<string, mixed>  $profile
     */
    private function persist(array $profile): void
    {
        $this->session->put($this->sessionKey('user'), $profile);
        $this->session->put($this->sessionKey('identity_at'), now()->timestamp);
        $this->session->save();
    }

    private function sessionKey(string $name): string
    {
        $key = config("laracloak.session.{$name}");

        if (! is_string($key) || trim($key) === '') {
            throw new ConfigurationException("Laracloak session key [{$name}] is missing.");
        }

        return trim($key);
    }
}
