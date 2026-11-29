<?php

declare(strict_types=1);

namespace Snairbef\Laracloak\Auth;

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\Eloquent\Model;
use RuntimeException;
use Snairbef\Laracloak\Contracts\UserResolver as Contract;

final class UserResolver implements Contract
{
    /**
     * @param  array<string, mixed>  $attributes
     */
    public function resolve(array $attributes): ?Authenticatable
    {
        $subject = $attributes['sub'] ?? null;

        if (! is_string($subject) || trim($subject) === '') {
            return null;
        }

        $model = $this->resolveModelClass();

        /** @var (Model&Authenticatable)|null $user */
        $user = $model::query()
            ->where('sub', trim($subject))
            ->first();

        if ($user !== null) {
            return $this->syncUser($user, $attributes);
        }

        if (! (bool) config('laracloak.user.provision', true)) {
            return null;
        }

        return $this->createUser($model, $attributes);
    }

    /**
     * @return class-string<Model&Authenticatable>
     */
    private function resolveModelClass(): string
    {
        $model = config('laracloak.user.model', 'App\\Models\\User');

        if (
            ! is_string($model)
            || ! is_a($model, Authenticatable::class, true)
            || ! is_a($model, Model::class, true)
        ) {
            throw new RuntimeException(
                'Laracloak user model must extend an Eloquent Authenticatable model.',
            );
        }

        /** @var class-string<Model&Authenticatable> $model */
        return $model;
    }

    /**
     * @param  Model&Authenticatable  $user
     * @param  array<string, mixed>  $attributes
     * @return Model&Authenticatable
     */
    private function syncUser(
        Model $user,
        array $attributes,
    ): Model {
        $user->forceFill($this->extractAttributes($attributes));

        if ($user->isDirty()) {
            $user->save();
        }

        return $user;
    }

    /**
     * @param  class-string<Model&Authenticatable>  $model
     * @param  array<string, mixed>  $attributes
     * @return Model&Authenticatable
     */
    private function createUser(
        string $model,
        array $attributes,
    ): Model {
        /** @var Model&Authenticatable $user */
        $user = new $model;

        $user->forceFill($this->extractAttributes($attributes));
        $user->save();

        return $user;
    }

    /**
     * @param  array<string, mixed>  $attributes
     * @return array<string, mixed>
     */
    private function extractAttributes(array $attributes): array
    {
        $email = $attributes['email'] ?? null;
        $emailVerified = $attributes['email_verified'] ?? null;
        $allowUnverifiedEmail = (bool) config('laracloak.user.sync_unverified_email', true);

        $canSyncEmail = is_string($email)
            && trim($email) !== ''
            && ($allowUnverifiedEmail || $emailVerified === true);

        return array_filter([
            'sub' => isset($attributes['sub']) && is_string($attributes['sub'])
                ? trim($attributes['sub'])
                : null,
            'name' => isset($attributes['name']) && is_string($attributes['name'])
                ? trim($attributes['name'])
                : null,
            'email' => $canSyncEmail ? trim($email) : null,
        ], static fn (mixed $value): bool => $value !== null);
    }
}
