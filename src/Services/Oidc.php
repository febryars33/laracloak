<?php

declare(strict_types=1);

namespace Snairbef\Laracloak\Services;

use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Log;
use Snairbef\Laracloak\Contracts\Discovery as DiscoveryContract;
use Snairbef\Laracloak\Contracts\Identity as IdentityContract;
use Snairbef\Laracloak\Contracts\Jwt as JwtContract;
use Snairbef\Laracloak\Contracts\Oidc as Contract;
use Snairbef\Laracloak\Contracts\Pkce as PkceContract;
use Snairbef\Laracloak\Contracts\Revocation as RevocationContract;
use Snairbef\Laracloak\Contracts\State as StateContract;
use Snairbef\Laracloak\Contracts\Token as TokenContract;
use Snairbef\Laracloak\Contracts\Userinfo as UserinfoContract;
use Snairbef\Laracloak\Exceptions\AuthenticationException;
use Snairbef\Laracloak\Exceptions\ConfigurationException;

final class Oidc implements Contract
{
    public function __construct(
        private readonly DiscoveryContract $discovery,
        private readonly TokenContract $token,
        private readonly UserinfoContract $userinfo,
        private readonly JwtContract $jwt,
        private readonly IdentityContract $identity,
        private readonly StateContract $state,
        private readonly PkceContract $pkce,
        private readonly RevocationContract $revocation,
    ) {}

    public function login(Request $request): RedirectResponse
    {
        $verifier = $this->pkce->generate();
        $flow = [
            'id' => bin2hex(random_bytes(8)),
            'state' => $this->state->generate(),
            'nonce' => $this->state->generate(),
            'verifier' => $verifier,
        ];

        $session = $request->session();
        $session->put($this->sessionKey('flow'), $flow);
        $session->save();

        Log::info('Laracloak OIDC login started.', [
            'flow_id' => $flow['id'],
        ]);

        $query = http_build_query([
            'response_type' => 'code',
            'client_id' => $this->clientId(),
            'redirect_uri' => $this->redirectUri(),
            'scope' => $this->scopes(),
            'state' => $flow['state'],
            'nonce' => $flow['nonce'],
            'code_challenge' => $this->pkce->challenge($verifier),
            'code_challenge_method' => 'S256',
        ]);

        $authorizationEndpoint = $this->discovery->endpoint('authorization_endpoint');

        return redirect()->away(
            $authorizationEndpoint.(str_contains($authorizationEndpoint, '?') ? '&' : '?').$query,
        );
    }

    public function callback(Request $request): RedirectResponse
    {
        $session = $request->session();
        $flow = $session->get($this->sessionKey('flow'));

        if (! is_array($flow)) {
            return $this->recoverInvalidFlow($request, 'Laracloak OIDC flow missing or expired.');
        }

        $flowId = is_string($flow['id'] ?? null) ? $flow['id'] : 'unknown';

        if (! $this->hasValidState($request, $flow)) {
            return $this->recoverInvalidFlow($request, 'Laracloak OIDC state mismatch or stale.', $flowId);
        }

        // State valid — bersihkan penanda retry agar sesi login berikutnya normal
        $session->forget('laracloak.callback_retried');

        $error = $request->query('error');

        if (is_string($error) && $error !== '') {
            $session->forget($this->sessionKey('flow'));
            $session->save();

            Log::warning('Laracloak OIDC provider returned error.', [
                'flow_id' => $flowId,
                'error' => $error,
                'error_description' => $request->query('error_description'),
            ]);

            throw new AuthenticationException("OIDC authentication failed [{$error}].");
        }

        $code = $request->query('code');

        if (! is_string($code) || $code === '') {
            throw new AuthenticationException('OIDC authorization code is missing.');
        }

        $nonce = $flow['nonce'] ?? null;
        $verifier = $flow['verifier'] ?? null;

        if (! is_string($nonce) || $nonce === '' || ! is_string($verifier) || $verifier === '') {
            return $this->recoverInvalidFlow($request, 'Laracloak OIDC flow payload incomplete.', $flowId);
        }

        $tokens = $this->token->exchangeCode($code, $verifier);

        $idToken = $tokens['id_token'] ?? null;

        if (! is_string($idToken) || $idToken === '') {
            throw new AuthenticationException('OIDC ID token is missing.');
        }

        $claims = $this->jwt->validateIdToken($idToken, $nonce);

        $accessToken = $tokens['access_token'] ?? null;

        if (! is_string($accessToken) || $accessToken === '') {
            throw new AuthenticationException('OIDC access token is missing.');
        }

        $expectedSubject = is_string($claims['sub'] ?? null) ? $claims['sub'] : null;
        $profile = $this->userinfo->fetch($accessToken, $expectedSubject);
        $subject = (string) $profile['sub'];

        $sid = is_string($claims['sid'] ?? null) && trim($claims['sid']) !== ''
            ? trim($claims['sid'])
            : null;

        if ($sid !== null) {
            $this->revocation->clear($sid);
            $session->put($this->sessionKey('sid'), $sid);
        } else {
            $session->forget($this->sessionKey('sid'));
        }

        $this->revocation->clear($subject);
        $this->revocation->clear('legacy:'.$subject);

        $session->put($this->sessionKey('token'), $tokens);
        $session->put($this->sessionKey('user'), $profile);
        $session->put($this->sessionKey('identity_at'), now()->timestamp);
        $session->forget($this->sessionKey('flow'));
        $session->save();

        Log::info('Laracloak OIDC callback completed.', [
            'flow_id' => $flowId,
            'has_sid' => $sid !== null,
        ]);

        return redirect()->intended('/');
    }

    public function logout(Request $request): RedirectResponse
    {
        $tokens = $this->storedTokens($request);
        $logoutUrl = is_array($tokens) ? $this->buildLogoutUrl($tokens) : null;

        Log::info('Laracloak OIDC logout started.', [
            'has_tokens' => is_array($tokens),
            'redirect_to_idp' => $logoutUrl !== null,
        ]);

        $this->identity->clear();
        $request->session()->forget([
            $this->sessionKey('flow'),
            $this->sessionKey('token'),
            $this->sessionKey('user'),
            $this->sessionKey('identity_at'),
            $this->sessionKey('sid'),
        ]);
        $request->session()->invalidate();
        $request->session()->regenerateToken();

        return $logoutUrl !== null
            ? redirect()->away($logoutUrl)
            : redirect('/');
    }

    /**
     * @return array<string, mixed>|null
     */
    public function refresh(Request $request): ?array
    {
        $tokens = $this->storedTokens($request);

        if (! is_array($tokens)) {
            return null;
        }

        $refreshToken = $tokens['refresh_token'] ?? null;

        if (! is_string($refreshToken) || trim($refreshToken) === '') {
            return null;
        }

        $refreshed = $this->token->refreshTokens(trim($refreshToken));
        $request->session()->put($this->sessionKey('token'), $refreshed);
        $request->session()->save();

        return $refreshed;
    }

    public function backchannel(mixed $logoutToken): void
    {
        if (! is_string($logoutToken) || trim($logoutToken) === '') {
            throw new AuthenticationException('OIDC logout token is missing.');
        }

        $claims = $this->jwt->validateLogoutToken($logoutToken);

        $sid = $claims['sid'] ?? null;
        $subject = $claims['sub'] ?? null;

        if (is_string($sid) && trim($sid) !== '') {
            $this->revocation->markRevoked(trim($sid));
        }

        if (is_string($subject) && trim($subject) !== '') {
            $cleanSub = trim($subject);
            $this->revocation->markRevoked($cleanSub);
            $this->revocation->markRevoked('legacy:'.$cleanSub);
        }

        Log::info('Laracloak OIDC back-channel logout processed.', [
            'has_sid' => is_string($sid) && trim($sid) !== '',
            'has_subject' => is_string($subject) && trim($subject) !== '',
        ]);
    }

    /**
     * @param  array<string, mixed>  $flow
     */
    private function assertState(
        Request $request,
        array $flow,
    ): void {
        $state = $request->query('state');

        if (
            ! is_string($state)
            || $state === ''
            || ! is_string($flow['state'] ?? null)
            || ! hash_equals($flow['state'], $state)
        ) {
            throw new AuthenticationException('Invalid OIDC state.');
        }
    }

    /**
     * @param  array<string, mixed>  $tokens
     */
    private function buildLogoutUrl(array $tokens): ?string
    {
        try {
            $endpoint = $this->discovery->endpoint('end_session_endpoint');
        } catch (\Throwable) {
            $endpoint = config('laracloak.logout_endpoint');
        }

        if (! is_string($endpoint) || trim($endpoint) === '') {
            return null;
        }

        $query = [
            'client_id' => $this->clientId(),
        ];

        $idToken = $tokens['id_token'] ?? null;
        $postLogoutRedirect = config('laracloak.post_logout_redirect_uri');

        if (is_string($idToken) && $idToken !== '') {
            $query['id_token_hint'] = $idToken;

            if (is_string($postLogoutRedirect) && $postLogoutRedirect !== '') {
                $query['post_logout_redirect_uri'] = $postLogoutRedirect;
            }
        }

        $cleanEndpoint = trim($endpoint);

        return $cleanEndpoint
            .(str_contains($cleanEndpoint, '?') ? '&' : '?')
            .http_build_query($query, '', '&', PHP_QUERY_RFC3986);
    }

    /**
     * @return array<string, mixed>|null
     */
    private function storedTokens(Request $request): ?array
    {
        $tokens = $request->session()->get($this->sessionKey('token'));

        return is_array($tokens) ? $tokens : null;
    }

    private function scopes(): string
    {
        $scopes = config('laracloak.scopes', []);

        if (! is_array($scopes)) {
            throw new ConfigurationException('OIDC scopes must be an array.');
        }

        $normalized = array_values(array_unique(array_filter(
            array_map(
                static fn (mixed $scope): string => is_string($scope) ? trim($scope) : '',
                $scopes,
            ),
            static fn (string $scope): bool => $scope !== '',
        )));

        if (! in_array('openid', $normalized, true)) {
            throw new ConfigurationException('OIDC scopes must include [openid].');
        }

        return implode(' ', $normalized);
    }

    private function clientId(): string
    {
        return $this->requiredConfig('laracloak.client.id');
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
        $value = config($key);

        if (! is_string($value) || trim($value) === '') {
            throw new ConfigurationException("Laracloak configuration [{$key}] is missing.");
        }

        return trim($value);
    }

    /**
     * @param  array<string, mixed>  $flow
     */
    private function hasValidState(
        Request $request,
        array $flow,
    ): bool {
        $state = $request->query('state');

        return is_string($state)
            && $state !== ''
            && is_string($flow['state'] ?? null)
            && hash_equals($flow['state'], $state);
    }

    private function recoverInvalidFlow(Request $request, string $reason, ?string $flowId = null, ): RedirectResponse
    {
        $session = $request->session();
        $session->forget($this->sessionKey('flow'));

        $already_retried = (bool) $session->get('laracloak.callback_retried', false);

        if (! $already_retried) {
            $session->put('laracloak.callback_retried', true);
            $session->save();

            Log::info($reason.' Restarting OIDC login flow.', array_filter([
                'flow_id' => $flowId,
            ]));

            return $this->login($request);
        }

        $session->forget('laracloak.callback_retried');
        $session->save();

        Log::warning($reason.' Redirecting to home after retry.', array_filter([
            'flow_id' => $flowId,
        ]));

        return redirect('/');
    }
}
