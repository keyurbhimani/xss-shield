<?php

namespace KD\XssShield\Console\Commands;

use Illuminate\Console\Command;
use Illuminate\Support\Facades\Route;

class ScanRoutesCommand extends Command
{
    protected $signature = 'xss-shield:scan-routes';
    protected $description = 'Scan routes for XSS protection status';

    public function handle(): int
    {
        $this->info('Scanning routes for XSS protection...');
        $this->newLine();

        $routes = Route::getRoutes();
        $protected = 0;
        $unprotected = 0;
        $results = [];

        foreach ($routes as $route) {
            $middleware = $route->middleware();
            $hasXssProtection = in_array('xss.shield', $middleware) ||
                in_array('KD\XssShield\Http\Middleware\XssProtection', $middleware);

            if ($hasXssProtection) {
                $protected++;
            } else {
                $unprotected++;
                if (in_array($route->methods()[0], ['POST', 'PUT', 'PATCH'])) {
                    $results[] = [
                        'Method' => implode('|', $route->methods()),
                        'URI' => $route->uri(),
                        'Status' => '⚠️  Unprotected',
                    ];
                }
            }
        }

        if (!empty($results)) {
            $this->warn('Unprotected routes that accept user input:');
            $this->table(['Method', 'URI', 'Status'], $results);
        }

        $this->newLine();
        $this->info("Summary:");
        $this->line("Protected routes: {$protected}");
        $this->line("Unprotected routes: {$unprotected}");

        return self::SUCCESS;
    }
}
