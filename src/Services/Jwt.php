<?php

declare(strict_types=1);

namespace Snairbef\Laracloak\Services;

use Firebase\JWT\JWK as FirebaseJWK;
use Firebase\JWT\JWT as FirebaseJWT;
use Illuminate\Support\Facades\Cache;
use Snairbef\Laracloak\Contracts\Discovery as DiscoveryContract;
use Snairbef\Laracloak\Contracts\Jwt as Contract;
use Snairbef\Laracloak\Exceptions\AuthenticationException;
use Snairbef\Laracloak\Http\Client;

final class Jwt implements Contract
{
    private const BACKCHANNEL_LOGOUT_EVENT =
        'http://schemas.openid.net/event/backchannel-logout';

    private const JWKS_CACHE_PREFIX = 'laracloak.jwks.';

    public function __construct(
        private readonly DiscoveryContract $discovery,
        private readonly Client $client,
    ) {}

    /**
     * @return array<string, mixed>
     */
    public function validateIdToken(
        string $token,
        ?string $expectedNonce = null,
    ): array {
        if (trim($token) === '') {
            throw new AuthenticationException('OIDC ID token is missing.');
        }

        try {
            $claims = (array) $this->decode($token);
        } catch (AuthenticationException $e) {
            throw $e;
        } catch (\Throwable $e) {
            throw new AuthenticationException(
                message: 'Invalid OIDC ID token.',
                previous: $e,
            );
        }

        $this->assertIssuer($claims);
        $this->assertAudience($claims);
        $this->assertSubject($claims);

        if ($expectedNonce !== null) {
            $this->assertNonce($claims, $expectedNonce);
        }

        return $claims;
    }

    /**
     * @return array<string, mixed>
     */
    public function validateLogoutToken(string $token): array
    {
        if (trim($token) === '') {
            throw new AuthenticationException('OIDC logout token is missing.');
        }

        try {
            $claims = (array) $this->decode($token);
        } catch (AuthenticationException $e) {
            throw $e;
        } catch (\Throwable $e) {
            throw new AuthenticationException(
                message: 'Invalid OIDC logout token.',
                previous: $e,
            );
        }

        if (array_key_exists('nonce', $claims)) {
            throw new AuthenticationException('OIDC logout token must not contain nonce.');
        }

        $this->assertLogoutEvent($claims);
        $this->assertIssuer($claims);
        $this->assertAudience($claims);
        $this->assertIssuedAt($claims);
        $this->assertJwtId($claims);
        $this->assertSubjectOrSession($claims);

        return $claims;
    }

    private function decode(string $token): object
    {
        $kid = $this->extractKid($token);
        $jwks = $this->jwks();

        if ($kid !== null && ! $this->hasKey($jwks, $kid)) {
            $jwks = $this->jwks(forceRefresh: true);
        }

        $leeway = max(0, (int) config('laracloak.jwt.leeway', 5));
        $previous = FirebaseJWT::$leeway;

        FirebaseJWT::$leeway = $leeway;

        try {
            return FirebaseJWT::decode(
                $token,
                FirebaseJWK::parseKeySet($jwks),
            );
        } finally {
            FirebaseJWT::$leeway = $previous;
        }
    }

    /**
     * @return array<string, mixed>
     */
    private function jwks(bool $forceRefresh = false): array
    {
        $key = $this->jwksCacheKey();

        if ($forceRefresh) {
            Cache::forget($key);
        }

        $ttl = max(60, (int) config('laracloak.cache.ttl', 3600));

        /** @var array<string, mixed> */
        return Cache::remember(
            $key,
            now()->addSeconds($ttl),
            fn (): array => $this->fetchJwks(),
        );
    }

    /**
     * @return array<string, mixed>
     */
    private function fetchJwks(): array
    {
        $jwks = $this->client
            ->get($this->discovery->endpoint('jwks_uri'))
            ->json();

        if (! is_array($jwks)) {
            throw new AuthenticationException('Invalid OIDC JWKS response.');
        }

        try {
            FirebaseJWK::parseKeySet($jwks);
        } catch (\Throwable $e) {
            throw new AuthenticationException(
                message: 'Invalid OIDC JWKS.',
                previous: $e,
            );
        }

        return $jwks;
    }

    private function extractKid(string $token): ?string
    {
        $parts = explode('.', $token);

        if (count($parts) !== 3) {
            return null;
        }

        try {
            $header = json_decode(
                FirebaseJWT::urlsafeB64Decode($parts[0]),
                true,
                flags: JSON_THROW_ON_ERROR,
            );
        } catch (\Throwable) {
            return null;
        }

        if (! is_array($header)) {
            return null;
        }

        $kid = $header['kid'] ?? null;

        return is_string($kid) && trim($kid) !== ''
            ? trim($kid)
            : null;
    }

    /**
     * @param  array<string, mixed>  $jwks
     */
    private function hasKey(
        array $jwks,
        string $kid,
    ): bool {
        $keys = $jwks['keys'] ?? null;

        if (! is_array($keys)) {
            return false;
        }

        foreach ($keys as $key) {
            if (
                is_array($key)
                && isset($key['kid'])
                && is_string($key['kid'])
                && hash_equals($key['kid'], $kid)
            ) {
                return true;
            }
        }

        return false;
    }

    /**
     * @param  array<string, mixed>  $claims
     */
    private function assertLogoutEvent(array $claims): void
    {
        $events = $claims['events'] ?? null;

        if (! is_object($events) && ! is_array($events)) {
            throw new AuthenticationException('Invalid OIDC logout event.');
        }

        $events = (array) $events;

        if (! array_key_exists(self::BACKCHANNEL_LOGOUT_EVENT, $events)) {
            throw new AuthenticationException('Invalid OIDC logout event.');
        }
    }

    /**
     * @param  array<string, mixed>  $claims
     */
    private function assertIssuer(array $claims): void
    {
        $actual = $claims['iss'] ?? null;

        if (! is_string($actual) || trim($actual) === '') {
            throw new AuthenticationException('OIDC token issuer is missing.');
        }

        $expected = $this->discovery->issuer();

        if (! hash_equals($expected, rtrim(trim($actual), '/'))) {
            throw new AuthenticationException('Invalid OIDC token issuer.');
        }
    }

    /**
     * @param  array<string, mixed>  $claims
     */
    private function assertAudience(array $claims): void
    {
        $audience = $claims['aud'] ?? null;
        $audiences = is_array($audience) ? $audience : [$audience];
        $clientId = trim((string) config('laracloak.client.id', ''));

        if ($clientId === '') {
            throw new AuthenticationException('OIDC client ID is missing.');
        }

        foreach ($audiences as $value) {
            if (
                is_string($value)
                && trim($value) !== ''
                && hash_equals($clientId, trim($value))
            ) {
                return;
            }
        }

        throw new AuthenticationException('Invalid OIDC token audience.');
    }

    /**
     * @param  array<string, mixed>  $claims
     */
    private function assertSubject(array $claims): void
    {
        $sub = $claims['sub'] ?? null;

        if (! is_string($sub) || trim($sub) === '') {
            throw new AuthenticationException('OIDC ID token subject is missing.');
        }
    }

    /**
     * @param  array<string, mixed>  $claims
     */
    private function assertSubjectOrSession(array $claims): void
    {
        $sub = $claims['sub'] ?? null;
        $sid = $claims['sid'] ?? null;

        $hasSub = is_string($sub) && trim($sub) !== '';
        $hasSid = is_string($sid) && trim($sid) !== '';

        if (! $hasSub && ! $hasSid) {
            throw new AuthenticationException('OIDC logout subject or session ID is missing.');
        }
    }

    /**
     * @param  array<string, mixed>  $claims
     */
    private function assertNonce(
        array $claims,
        string $expectedNonce,
    ): void {
        $actual = $claims['nonce'] ?? null;

        if (
            ! is_string($actual)
            || $actual === ''
            || ! hash_equals($expectedNonce, $actual)
        ) {
            throw new AuthenticationException('Invalid OIDC nonce.');
        }
    }

    /**
     * @param  array<string, mixed>  $claims
     */
    private function assertIssuedAt(array $claims): void
    {
        $iat = $claims['iat'] ?? null;

        if (! is_int($iat) && ! is_float($iat) && ! is_numeric($iat)) {
            throw new AuthenticationException('OIDC logout token iat is missing.');
        }
    }

    /**
     * @param  array<string, mixed>  $claims
     */
    private function assertJwtId(array $claims): void
    {
        $jti = $claims['jti'] ?? null;

        if (! is_string($jti) || trim($jti) === '') {
            throw new AuthenticationException('OIDC logout token jti is missing.');
        }
    }

    private function jwksCacheKey(): string
    {
        return self::JWKS_CACHE_PREFIX.sha1($this->discovery->issuer());
    }
}
