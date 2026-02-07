<?php

namespace KD\XssShield;

use Illuminate\Support\ServiceProvider;
use Illuminate\Support\Facades\Blade;
use Illuminate\Support\Facades\Validator;
use KD\XssShield\Services\XssShieldService;
use KD\XssShield\Http\Middleware\XssProtection;
use KD\XssShield\Http\Middleware\CspMiddleware;
use KD\XssShield\Validation\Rules\XssProtectionRule;

class XssShieldServiceProvider extends ServiceProvider
{
    /**
     * Register services.
     */
    public function register(): void
    {
        $this->mergeConfigFrom(
            __DIR__ . '/../config/xss-shield.php',
            'xss-shield'
        );

        $this->app->singleton('xss-shield', function ($app) {
            return new XssShieldService();
        });
    }

    /**
     * Bootstrap services.
     */
    public function boot(): void
    {
        // Publish configuration
        $this->publishes([
            __DIR__ . '/../config/xss-shield.php' => config_path('xss-shield.php'),
        ], 'xss-shield-config');

        // Publish migrations
        $this->publishes([
            __DIR__ . '/../database/migrations' => database_path('migrations'),
        ], 'xss-shield-migrations');

        // Publish views
        $this->publishes([
            __DIR__ . '/../resources/views' => resource_path('views/vendor/xss-shield'),
        ], 'xss-shield-views');

        // Load migrations
        $this->loadMigrationsFrom(__DIR__ . '/../database/migrations');

        // Load routes
        if (config('xss-shield.dashboard.enabled')) {
            $this->loadRoutesFrom(__DIR__ . '/../routes/web.php');
        }

        // Load views
        $this->loadViewsFrom(__DIR__ . '/../resources/views', 'xss-shield');

        // Register middleware
        $router = $this->app['router'];
        $router->aliasMiddleware('xss.shield', XssProtection::class);
        $router->aliasMiddleware('xss.csp', CspMiddleware::class);

        // Register Blade directives
        $this->registerBladeDirectives();

        // Register validation rules
        $this->registerValidationRules();

        // Register commands
        if ($this->app->runningInConsole()) {
            $this->commands([
                Console\Commands\InstallCommand::class,
                Console\Commands\TestProtectionCommand::class,
                Console\Commands\BenchmarkCommand::class,
                Console\Commands\GenerateReportCommand::class,
                Console\Commands\UpdateThreatsCommand::class,
                Console\Commands\ScanRoutesCommand::class,
            ]);
        }
    }

    /**
     * Register Blade directives.
     */
    protected function registerBladeDirectives(): void
    {
        Blade::directive('xss', function ($expression) {
            return "<?php echo app('xss-shield')->clean({$expression}); ?>";
        });

        Blade::directive('xssHtml', function ($expression) {
            return "<?php echo app('xss-shield')->cleanHtml({$expression}); ?>";
        });

        Blade::directive('safeHtml', function ($expression) {
            return "<?php echo app('xss-shield')->cleanHtml({$expression}, 'relaxed'); ?>";
        });
    }

    /**
     * Register validation rules.
     */
    protected function registerValidationRules(): void
    {
        Validator::extend('xss', function ($attribute, $value, $parameters, $validator) {
            $policy = $parameters[0] ?? config('xss-shield.default_policy');
            $options = [];

            // Parse additional parameters
            if (count($parameters) > 1) {
                for ($i = 1; $i < count($parameters); $i++) {
                    if (str_starts_with($parameters[$i], 'allow:')) {
                        $options['allow'] = explode(',', substr($parameters[$i], 6));
                    }
                }
            }

            return app('xss-shield')->isSafe($value, $policy, $options);
        });

        Validator::replacer('xss', function ($message, $attribute, $rule, $parameters) {
            return str_replace(':attribute', $attribute, 'The :attribute contains potentially malicious content.');
        });
    }
}
