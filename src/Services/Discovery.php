<?php

declare(strict_types=1);

namespace Snairbef\Laracloak\Services;

use Illuminate\Support\Facades\Cache;
use Snairbef\Laracloak\Contracts\Discovery as Contract;
use Snairbef\Laracloak\Exceptions\ConfigurationException;
use Snairbef\Laracloak\Http\Client;

final class Discovery implements Contract
{
    public function __construct(
        private readonly Client $client,
    ) {}

    /**
     * @return array<string, mixed>
     */
    public function document(): array
    {
        $ttl = max(60, (int) config('laracloak.cache.ttl', 3600));

        /** @var array<string, mixed> */
        return Cache::remember(
            $this->cacheKey(),
            now()->addSeconds($ttl),
            fn (): array => $this->fetch(),
        );
    }

    public function issuer(): string
    {
        $expected = $this->configuredIssuer();
        $document = $this->document();
        $actual = $document['issuer'] ?? null;

        if (! is_string($actual) || trim($actual) === '') {
            throw new ConfigurationException('OIDC discovery issuer is missing.');
        }

        $normalizedActual = rtrim(trim($actual), '/');

        if (! hash_equals($expected, $normalizedActual)) {
            throw new ConfigurationException(
                "OIDC discovery issuer [{$normalizedActual}] does not match expected [{$expected}].",
            );
        }

        return $normalizedActual;
    }

    public function endpoint(string $key): string
    {
        $this->issuer();

        $document = $this->document();
        $value = $document[$key] ?? null;

        if (! is_string($value) || trim($value) === '') {
            throw new ConfigurationException("OIDC discovery field [{$key}] is missing.");
        }

        return trim($value);
    }

    /**
     * @return array<string, mixed>
     */
    private function fetch(): array
    {
        $issuer = $this->configuredIssuer();

        $response = $this->client->get(
            $issuer.'/.well-known/openid-configuration',
        );

        $document = $response->json();

        if (! is_array($document)) {
            throw new ConfigurationException('Invalid OIDC discovery response.');
        }

        $docIssuer = $document['issuer'] ?? null;

        if (! is_string($docIssuer) || trim($docIssuer) === '') {
            throw new ConfigurationException('OIDC discovery document missing issuer.');
        }

        if (! hash_equals($issuer, rtrim(trim($docIssuer), '/'))) {
            throw new ConfigurationException(
                'OIDC discovery document issuer mismatch.',
            );
        }

        return $document;
    }

    private function configuredIssuer(): string
    {
        $issuer = config('laracloak.issuer');

        if (! is_string($issuer) || trim($issuer) === '') {
            throw new ConfigurationException('OIDC issuer is not configured.');
        }

        $normalized = rtrim(trim($issuer), '/');

        if (! filter_var($normalized, FILTER_VALIDATE_URL)) {
            throw new ConfigurationException("Invalid OIDC issuer: {$normalized}");
        }

        return $normalized;
    }

    private function cacheKey(): string
    {
        return 'laracloak.discovery.'.sha1($this->configuredIssuer());
    }
}
