<?php

declare(strict_types=1);

namespace Snairbef\Laracloak\Facades;

use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Facade;
use Snairbef\Laracloak\Contracts\Oidc;

/**
 * @method static RedirectResponse login(Request $request)
 * @method static RedirectResponse callback(Request $request)
 * @method static RedirectResponse logout(Request $request)
 * @method static array<string, mixed>|null refresh(Request $request)
 * @method static void backchannel(mixed $logoutToken)
 *
 * @see Oidc
 */
final class Laracloak extends Facade
{
    protected static function getFacadeAccessor(): string
    {
        return 'laracloak';
    }
}
