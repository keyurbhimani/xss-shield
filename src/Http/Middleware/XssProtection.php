<?php

namespace KD\XssShield\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use KD\XssShield\Events\XssAttackDetected;
use KD\XssShield\Services\LogService;
use Symfony\Component\HttpFoundation\Response;

class XssProtection
{
    /**
     * Handle an incoming request.
     */
    public function handle(Request $request, Closure $next, string $policy = null): Response
    {
        $policy = $policy ?? config('xss-shield.default_policy', 'moderate');
        $excludedRoutes = config('xss-shield.excluded_routes', []);
        $excludedKeys = config('xss-shield.excluded_keys', []);

        // Check if route is excluded
        foreach ($excludedRoutes as $excludedRoute) {
            if ($request->is($excludedRoute)) {
                return $next($request);
            }
        }

        // Get XSS Shield service
        $xssShield = app('xss-shield');

        // Sanitize request data
        $sanitized = $this->sanitizeInput($request->all(), $policy, $excludedKeys, $xssShield);

        // Detect attacks before sanitization
        $this->detectAttacks($request->all(), $sanitized, $request);

        // Replace request data with sanitized data
        $request->merge($sanitized);

        return $next($request);
    }

    /**
     * Sanitize input data.
     */
    protected function sanitizeInput(array $data, string $policy, array $excludedKeys, $xssShield): array
    {
        return $xssShield->sanitizeRequest($data, $policy, $excludedKeys);
    }

    /**
     * Detect XSS attacks in input.
     */
    protected function detectAttacks(array $original, array $sanitized, Request $request): void
    {
        if (!config('xss-shield.logging.enabled')) {
            return;
        }

        foreach ($original as $key => $value) {
            if (is_string($value) && isset($sanitized[$key]) && $value !== $sanitized[$key]) {
                // Attack detected - value was modified
                event(new XssAttackDetected([
                    'ip' => $request->ip(),
                    'url' => $request->fullUrl(),
                    'method' => $request->method(),
                    'field' => $key,
                    'payload' => $value,
                    'sanitized' => $sanitized[$key],
                    'user_id' => auth()->id(),
                    'user_agent' => $request->userAgent(),
                ]));

                // Log the attack
                if (class_exists(LogService::class)) {
                    app(LogService::class)->logAttack([
                        'type' => 'xss_attempt',
                        'ip' => $request->ip(),
                        'url' => $request->fullUrl(),
                        'method' => $request->method(),
                        'field' => $key,
                        'payload' => config('xss-shield.logging.capture_payload') ? $value : '[redacted]',
                        'user_id' => config('xss-shield.logging.capture_user') ? auth()->id() : null,
                        'user_agent' => config('xss-shield.logging.capture_user_agent') ? $request->userAgent() : null,
                    ]);
                }
            }
        }
    }
}
