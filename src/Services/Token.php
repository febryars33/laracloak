<?php

declare(strict_types=1);

namespace Snairbef\Laracloak\Services;

use Illuminate\Contracts\Cache\LockTimeoutException;
use Illuminate\Session\Store;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Log;
use Snairbef\Laracloak\Contracts\Discovery as DiscoveryContract;
use Snairbef\Laracloak\Contracts\Jwt as JwtContract;
use Snairbef\Laracloak\Contracts\Token as Contract;
use Snairbef\Laracloak\Exceptions\AuthenticationException;
use Snairbef\Laracloak\Exceptions\ConfigurationException;
use Snairbef\Laracloak\Exceptions\HttpException;
use Snairbef\Laracloak\Http\Client;

final class Token implements Contract
{
    public function __construct(
        private readonly Client $client,
        private readonly DiscoveryContract $discovery,
        private readonly JwtContract $jwt,
        private readonly Store $session,
    ) {}

    /**
     * @return array<string, mixed>
     */
    public function exchangeCode(
        string $code,
        string $verifier,
    ): array {
        if (trim($code) === '' || trim($verifier) === '') {
            throw new AuthenticationException('OIDC authorization code or PKCE verifier is missing.');
        }

        $tokens = $this->requestToken([
            'grant_type' => 'authorization_code',
            'code' => trim($code),
            'client_id' => $this->clientId(),
            'redirect_uri' => $this->redirectUri(),
            'code_verifier' => trim($verifier),
        ]);

        $now = now()->timestamp;
        $tokens['created_at'] = $now;
        $tokens['session_started_at'] ??= $now;

        return $tokens;
    }

    /**
     * @return array<string, mixed>
     */
    public function refreshTokens(string $refreshToken): array
    {
        if (trim($refreshToken) === '') {
            throw new AuthenticationException('OIDC refresh token is missing.');
        }

        $previous = $this->storedTokens();
        $previousSubject = $this->extractSubjectFromIdToken($previous['id_token'] ?? null);
        $sessionStartedAt = is_numeric($previous['session_started_at'] ?? null)
            ? (int) $previous['session_started_at']
            : (is_numeric($previous['created_at'] ?? null)
                ? (int) $previous['created_at']
                : now()->timestamp);

        try {
            $tokens = $this->requestToken([
                'grant_type' => 'refresh_token',
                'refresh_token' => trim($refreshToken),
                'client_id' => $this->clientId(),
            ]);
        } catch (\Throwable $e) {
            if ($e instanceof AuthenticationException) {
                throw $e;
            }

            throw new AuthenticationException(
                message: 'OIDC refresh token is invalid or revoked.',
                previous: $e,
            );
        }

        if (isset($tokens['id_token']) && is_string($tokens['id_token']) && $tokens['id_token'] !== '') {
            $claims = $this->jwt->validateIdToken($tokens['id_token']);
            $newSubject = $claims['sub'] ?? null;

            if (
                $previousSubject !== null
                && is_string($newSubject)
                && $newSubject !== ''
                && ! hash_equals($previousSubject, $newSubject)
            ) {
                throw new AuthenticationException('OIDC refreshed ID token subject mismatch.');
            }
        } elseif (isset($previous['id_token']) && is_string($previous['id_token']) && $previous['id_token'] !== '') {
            $tokens['id_token'] = $previous['id_token'];
        }

        $tokens['refresh_token'] ??= $refreshToken;
        $tokens['created_at'] = now()->timestamp;
        $tokens['session_started_at'] = $sessionStartedAt;

        return $tokens;
    }

    public function resolveAccessToken(): ?string
    {
        $tokens = $this->storedTokens();

        if ($tokens === null) {
            return null;
        }

        if ($this->exceededMaxLifetime($tokens)) {
            Log::info('Laracloak OIDC session exceeded max lifetime, purging.');
            $this->purgeAll();

            return null;
        }

        $accessToken = $this->nonEmptyString($tokens['access_token'] ?? null);

        if ($accessToken === null) {
            Log::info('Laracloak access token missing from session, purging.');
            $this->purgeAll();

            return null;
        }

        if (! $this->isExpired($tokens)) {
            return $accessToken;
        }

        return $this->renewAccessToken();
    }

    private function renewAccessToken(): ?string
    {
        try {
            return Cache::lock(
                $this->lockKey(),
                $this->lockSeconds(),
            )->block(
                $this->lockBlock(),
                function (): ?string {
                    $tokens = $this->storedTokens();

                    if ($tokens === null) {
                        return null;
                    }

                    if ($this->exceededMaxLifetime($tokens)) {
                        $this->purgeAll();

                        return null;
                    }

                    $existingAccess = $this->nonEmptyString($tokens['access_token'] ?? null);

                    if ($existingAccess !== null && ! $this->isExpired($tokens)) {
                        return $existingAccess;
                    }

                    $refreshToken = $this->nonEmptyString($tokens['refresh_token'] ?? null);

                    if ($refreshToken === null) {
                        Log::info('Laracloak refresh token missing, purging session.');
                        $this->purgeAll();

                        return null;
                    }

                    try {
                        $refreshed = $this->refreshTokens($refreshToken);
                    } catch (AuthenticationException $e) {
                        Log::info('Laracloak token refresh failed, purging session.', [
                            'reason' => $e->getMessage(),
                        ]);
                        $this->purgeAll();

                        return null;
                    }

                    $newAccess = $this->nonEmptyString($refreshed['access_token'] ?? null);

                    if ($newAccess === null) {
                        Log::info('Laracloak refresh response missing access token, purging session.');
                        $this->purgeAll();

                        return null;
                    }

                    $this->storeTokens($refreshed);

                    return $newAccess;
                },
            );
        } catch (LockTimeoutException $e) {
            throw new AuthenticationException(
                message: 'Unable to refresh the OIDC access token.',
                previous: $e,
            );
        }
    }

    /**
     * @param  array<string, mixed>  $tokens
     */
    private function isExpired(array $tokens): bool
    {
        $created = $tokens['created_at'] ?? null;
        $expiresIn = $tokens['expires_in'] ?? null;

        if (! is_numeric($created) || ! is_numeric($expiresIn)) {
            return true;
        }

        return now()->timestamp >= ((int) $created + (int) $expiresIn - 30);
    }

    /**
     * @param  array<string, mixed>  $tokens
     */
    private function exceededMaxLifetime(array $tokens): bool
    {
        $maxLifetime = (int) config('laracloak.session.max_lifetime', 3600);

        if ($maxLifetime <= 0) {
            return false;
        }

        $startedAt = $tokens['session_started_at'] ?? ($tokens['created_at'] ?? null);

        if (! is_numeric($startedAt)) {
            return false;
        }

        return (now()->timestamp - (int) $startedAt) >= $maxLifetime;
    }

    private function extractSubjectFromIdToken(mixed $idToken): ?string
    {
        if (! is_string($idToken) || $idToken === '') {
            return null;
        }

        $parts = explode('.', $idToken);

        if (count($parts) !== 3) {
            return null;
        }

        $payload = json_decode(
            (string) base64_decode(strtr($parts[1], '-_', '+/'), true),
            true,
        );

        if (! is_array($payload)) {
            return null;
        }

        return $this->nonEmptyString($payload['sub'] ?? null);
    }

    /**
     * @return array<string, mixed>|null
     */
    private function storedTokens(): ?array
    {
        $tokens = $this->session->get($this->sessionKey('token'));

        return is_array($tokens) ? $tokens : null;
    }

    /**
     * @param  array<string, mixed>  $tokens
     */
    private function storeTokens(array $tokens): void
    {
        $this->session->put($this->sessionKey('token'), $tokens);
        $this->session->save();
    }

    private function purgeAll(): void
    {
        $this->session->forget([
            $this->sessionKey('token'),
            $this->sessionKey('user'),
            $this->sessionKey('identity_at'),
            $this->sessionKey('sid'),
        ]);
        $this->session->save();
    }

    /**
     * @param  array<string, mixed>  $payload
     * @return array<string, mixed>
     */
    private function requestToken(array $payload): array
    {
        $method = (string) config('laracloak.authentication.method', 'client_secret_post');

        if ($method === 'client_secret_post') {
            $payload['client_secret'] = $this->clientSecret();
        } elseif ($method === 'client_secret_basic') {
            $payload['client_assertion_type'] ??= null;
            unset($payload['client_assertion_type']);
        }

        $endpoint = $this->discovery->endpoint('token_endpoint');

        if ($method === 'client_secret_basic') {
            $basic = base64_encode($this->clientId().':'.$this->clientSecret());
            $response = Http::timeout(
                max(1, (int) config('laracloak.http.timeout', 10)),
            )->connectTimeout(
                max(1, (int) config('laracloak.http.connect_timeout', 5)),
            )->acceptJson()
                ->withHeaders(['Authorization' => 'Basic '.$basic])
                ->asForm()
                ->post($endpoint, $payload);

            if ($response->failed()) {
                throw new HttpException($response);
            }

            $tokens = $response->json();
        } else {
            $tokens = $this->client->post($endpoint, $payload)->json();
        }

        if (! is_array($tokens)) {
            throw new AuthenticationException('Invalid OIDC token response.');
        }

        return $tokens;
    }

    private function lockKey(): string
    {
        return 'laracloak.token.'.sha1($this->clientId().'|'.$this->session->getId());
    }

    private function lockSeconds(): int
    {
        return max(1, (int) config('laracloak.lock.seconds', 20));
    }

    private function lockBlock(): int
    {
        return max(1, (int) config('laracloak.lock.block', 5));
    }

    private function clientId(): string
    {
        return $this->requiredConfig('laracloak.client.id');
    }

    private function clientSecret(): string
    {
        return $this->requiredConfig('laracloak.client.secret');
    }

    private function redirectUri(): string
    {
        return $this->requiredConfig('laracloak.redirect.login');
    }

    private function sessionKey(string $name): string
    {
        return $this->requiredConfig("laracloak.session.{$name}");
    }

    private function requiredConfig(string $key): string
    {
        $value = $this->nonEmptyString(config($key));

        if ($value === null) {
            throw new ConfigurationException("Laracloak configuration [{$key}] is missing.");
        }

        return $value;
    }

    private function nonEmptyString(mixed $value): ?string
    {
        if (! is_string($value) || trim($value) === '') {
            return null;
        }

        return trim($value);
    }
}
