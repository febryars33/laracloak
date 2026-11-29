<?php

declare(strict_types=1);

namespace Snairbef\Laracloak;

use Firebase\JWT\JWT as FirebaseJWT;
use Illuminate\Auth\AuthManager;
use Illuminate\Auth\Middleware\Authenticate;
use Illuminate\Contracts\Foundation\Application;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\ServiceProvider;
use Snairbef\Laracloak\Auth\Guard;
use Snairbef\Laracloak\Auth\Provider;
use Snairbef\Laracloak\Auth\UserResolver;
use Snairbef\Laracloak\Contracts\Discovery as DiscoveryContract;
use Snairbef\Laracloak\Contracts\Identity as IdentityContract;
use Snairbef\Laracloak\Contracts\Jwt as JwtContract;
use Snairbef\Laracloak\Contracts\Oidc as OidcContract;
use Snairbef\Laracloak\Contracts\Pkce as PkceContract;
use Snairbef\Laracloak\Contracts\Revocation as RevocationContract;
use Snairbef\Laracloak\Contracts\State as StateContract;
use Snairbef\Laracloak\Contracts\Token as TokenContract;
use Snairbef\Laracloak\Contracts\Userinfo as UserinfoContract;
use Snairbef\Laracloak\Contracts\UserResolver as UserResolverContract;
use Snairbef\Laracloak\Http\Client;
use Snairbef\Laracloak\Services\Discovery;
use Snairbef\Laracloak\Services\Identity;
use Snairbef\Laracloak\Services\Jwt;
use Snairbef\Laracloak\Services\Oidc;
use Snairbef\Laracloak\Services\Revocation;
use Snairbef\Laracloak\Services\Token;
use Snairbef\Laracloak\Services\Userinfo;
use Snairbef\Laracloak\Support\Pkce;
use Snairbef\Laracloak\Support\State;

final class LaracloakServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $this->mergeConfigFrom(
            __DIR__.'/../config/laracloak.php',
            'laracloak',
        );

        $this->registerServices();
        $this->registerContracts();
    }

    public function boot(): void
    {
        FirebaseJWT::$leeway = max(
            0,
            (int) config('laracloak.jwt.leeway', 5),
        );

        $this->registerPublishing();
        $this->loadRoutesFrom(__DIR__.'/../routes/web.php');
        $this->registerGuard();
        $this->registerProvider();

        Authenticate::redirectUsing(
            static fn () => route('laracloak.login'),
        );
    }

    private function registerServices(): void
    {
        foreach ([
            Client::class,
            Discovery::class,
            Userinfo::class,
            Jwt::class,
            Revocation::class,
            State::class,
            Pkce::class,
        ] as $singleton) {
            $this->app->singleton($singleton);
        }

        foreach ([
            Token::class,
            Identity::class,
            Oidc::class,
        ] as $scoped) {
            $this->app->scoped($scoped);
        }
    }

    private function registerContracts(): void
    {
        $bindings = [
            DiscoveryContract::class => Discovery::class,
            IdentityContract::class => Identity::class,
            JwtContract::class => Jwt::class,
            OidcContract::class => Oidc::class,
            PkceContract::class => Pkce::class,
            RevocationContract::class => Revocation::class,
            StateContract::class => State::class,
            TokenContract::class => Token::class,
            UserinfoContract::class => Userinfo::class,
            UserResolverContract::class => UserResolver::class,
        ];

        foreach ($bindings as $contract => $implementation) {
            $this->app->alias($implementation, $contract);
        }

        $this->app->scoped('laracloak', static fn (Application $app): OidcContract => $app->make(OidcContract::class));
    }

    private function registerPublishing(): void
    {
        $this->publishes([
            __DIR__.'/../config/laracloak.php' => config_path('laracloak.php'),
        ], 'laracloak-config');

        $this->publishes([
            __DIR__.'/../database/migrations' => database_path('migrations'),
        ], 'laracloak-migrations');
    }

    private function registerGuard(): void
    {
        Auth::extend(
            'laracloak',
            static function (
                Application $app,
                string $name,
                array $config,
            ): Guard {
                /** @var AuthManager $auth */
                $auth = $app->make('auth');

                return new Guard(
                    $name,
                    $app->make(IdentityContract::class),
                    $app->make('session.store'),
                    $auth->createUserProvider($config['provider'] ?? null),
                    $app->make(RevocationContract::class),
                    $app->make(UserResolverContract::class),
                );
            },
        );
    }

    private function registerProvider(): void
    {
        Auth::provider(
            'laracloak',
            static fn (Application $app, array $config): Provider => new Provider(
                $app->make(IdentityContract::class),
            ),
        );
    }
}
