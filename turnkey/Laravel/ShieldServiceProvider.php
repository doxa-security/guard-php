<?php

declare(strict_types=1);

namespace Doxa\Laravel;

use Doxa\Shield;
use Illuminate\Support\ServiceProvider;

/**
 * Registers Doxa Shield in a Laravel app. Enabled by package auto-discovery (composer.json
 * extra.laravel.providers), so an integrator only has to add the middleware to the stack:
 *
 *   // bootstrap/app.php (Laravel 11+):
 *   ->withMiddleware(function ($middleware) {
 *       $middleware->prepend(\Doxa\Laravel\DoxaShield::class);
 *   })
 *
 * Settings come from config/doxa.php (publish it with `php artisan vendor:publish --tag=doxa-shield`),
 * which is the same options array Doxa\Shield::make() takes. A single Shield is shared across requests,
 * so the rules bundle and counters are built once.
 */
final class ShieldServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $this->mergeConfigFrom(__DIR__ . '/config/doxa.php', 'doxa');

        $this->app->singleton(Shield::class, static function ($app): Shield {
            $config = $app['config']->get('doxa', []);
            return Shield::make(is_array($config) ? $config : []);
        });

        // Resolve the middleware with the shared Shield injected.
        $this->app->singleton(DoxaShield::class, static fn ($app): DoxaShield => new DoxaShield($app->make(Shield::class)));
    }

    public function boot(): void
    {
        $this->publishes([__DIR__ . '/config/doxa.php' => $this->app->configPath('doxa.php')], 'doxa-shield');
    }
}
