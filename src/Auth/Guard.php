<?php

declare(strict_types=1);

namespace Snairbef\Laracloak\Auth;

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Auth\StatefulGuard;
use Illuminate\Contracts\Auth\UserProvider;
use Illuminate\Session\Store;
use Snairbef\Laracloak\Contracts\Identity as IdentityContract;
use Snairbef\Laracloak\Contracts\Revocation as RevocationContract;
use Snairbef\Laracloak\Contracts\UserResolver as UserResolverContract;

final class Guard implements StatefulGuard
{
    private ?Authenticatable $user = null;

    private bool $checked = false;

    public function __construct(
        private readonly string $name,
        private readonly IdentityContract $identity,
        private readonly Store $session,
        private UserProvider $provider,
        private readonly RevocationContract $revocation,
        private readonly UserResolverContract $resolver,
    ) {}

    public function check(): bool
    {
        return $this->user() !== null;
    }

    public function guest(): bool
    {
        return ! $this->check();
    }

    public function user(): ?Authenticatable
    {
        if ($this->checked) {
            return $this->user;
        }

        $this->checked = true;

        $initial = $this->identity->current();

        if ($initial === null) {
            return null;
        }

        $initialSubject = $this->extractSubject($initial);

        if ($initialSubject === null || $this->isRevoked($initialSubject, $this->extractSid())) {
            return $this->clearSession();
        }

        $attributes = $this->identity->resolve();

        if ($attributes === null) {
            return $this->clearSession();
        }

        $subject = $this->extractSubject($attributes);

        if ($subject === null || $this->isRevoked($subject, $this->extractSid())) {
            return $this->clearSession();
        }

        return $this->user = $this->resolver->resolve($attributes);
    }

    public function id(): mixed
    {
        return $this->user()?->getAuthIdentifier();
    }

    public function validate(array $credentials = []): bool
    {
        return $this->user() !== null;
    }

    public function hasUser(): bool
    {
        return $this->user !== null;
    }

    public function setUser(Authenticatable $user): static
    {
        $this->user = $user;
        $this->checked = true;

        return $this;
    }

    public function login(
        Authenticatable $user,
        $remember = false,
    ): void {
        $this->setUser($user);
    }

    public function attempt(
        array $credentials = [],
        $remember = false,
    ): bool {
        return $this->check();
    }

    public function loginUsingId(
        $id,
        $remember = false,
    ): Authenticatable|false {
        $user = $this->provider->retrieveById($id);

        if ($user === null) {
            return false;
        }

        $this->login($user, $remember);

        return $user;
    }

    public function once(array $credentials = []): bool
    {
        return $this->validate($credentials);
    }

    public function onceUsingId($id): Authenticatable|false
    {
        return $this->loginUsingId($id);
    }

    public function viaRemember(): bool
    {
        return false;
    }

    public function logout(): void
    {
        $this->clearSession();
    }

    public function getName(): string
    {
        return $this->name;
    }

    public function oidc(): bool
    {
        return true;
    }

    /**
     * @param  array<string, mixed>  $attributes
     */
    private function extractSubject(array $attributes): ?string
    {
        $subject = $attributes['sub'] ?? null;

        return is_string($subject) && trim($subject) !== ''
            ? trim($subject)
            : null;
    }

    private function extractSid(): ?string
    {
        $sid = $this->session->get((string) config('laracloak.session.sid'));

        return is_string($sid) && trim($sid) !== ''
            ? trim($sid)
            : null;
    }

    private function isRevoked(
        string $subject,
        ?string $sid,
    ): bool {
        if ($sid !== null && $this->revocation->isRevoked($sid)) {
            return true;
        }

        if ($this->revocation->isRevoked($subject)) {
            return true;
        }

        return $sid === null && $this->revocation->isRevoked('legacy:'.$subject);
    }

    private function clearSession(): null
    {
        $this->identity->clear();

        $this->session->forget([
            (string) config('laracloak.session.flow'),
            (string) config('laracloak.session.token'),
            (string) config('laracloak.session.user'),
            (string) config('laracloak.session.identity_at'),
            (string) config('laracloak.session.sid'),
        ]);

        $this->user = null;

        return null;
    }
}
