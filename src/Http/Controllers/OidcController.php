<?php

declare(strict_types=1);

namespace Snairbef\Laracloak\Http\Controllers;

use Illuminate\Http\JsonResponse;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Routing\Controller;
use Illuminate\Support\Facades\Log;
use Snairbef\Laracloak\Contracts\Oidc as OidcContract;

final class OidcController extends Controller
{
    public function __construct(
        private readonly OidcContract $oidc,
    ) {}

    public function login(Request $request): RedirectResponse
    {
        return $this->oidc->login($request);
    }

    public function callback(Request $request): RedirectResponse
    {
        return $this->oidc->callback($request);
    }

    public function logout(Request $request): RedirectResponse
    {
        return $this->oidc->logout($request);
    }

    public function backchannel(Request $request): JsonResponse
    {
        try {
            $this->oidc->backchannel($request->input('logout_token'));

            return response()->json(['status' => 'ok'], 200);
        } catch (\Throwable $e) {
            Log::warning(
                'Laracloak back-channel logout rejected.',
                [
                    'exception' => $e::class,
                    'message' => $e->getMessage(),
                ],
            );

            return response()->json(
                [
                    'error' => 'invalid_request',
                    'error_description' => $e->getMessage(),
                ],
                400,
            );
        }
    }
}
