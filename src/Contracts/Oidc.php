<?php

declare(strict_types=1);

namespace Snairbef\Laracloak\Contracts;

use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Snairbef\Laracloak\Exceptions\AuthenticationException;

interface Oidc
{
    public function login(Request $request): RedirectResponse;

    /**
     * @throws AuthenticationException
     */
    public function callback(Request $request): RedirectResponse;

    public function logout(Request $request): RedirectResponse;

    /**
     * @return array<string, mixed>|null
     */
    public function refresh(Request $request): ?array;

    /**
     * @throws AuthenticationException
     */
    public function backchannel(mixed $logoutToken): void;
}
