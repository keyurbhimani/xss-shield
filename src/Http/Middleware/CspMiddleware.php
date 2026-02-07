<?php

namespace KD\XssShield\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use KD\XssShield\Services\CspService;
use Symfony\Component\HttpFoundation\Response;

class CspMiddleware
{
    protected CspService $cspService;

    public function __construct(CspService $cspService)
    {
        $this->cspService = $cspService;
    }

    /**
     * Handle an incoming request.
     */
    public function handle(Request $request, Closure $next): Response
    {
        if (!config('xss-shield.csp.enabled')) {
            return $next($request);
        }

        // Generate nonce if auto_nonce is enabled
        if (config('xss-shield.csp.auto_nonce')) {
            $this->cspService->generateNonce();
        }

        $response = $next($request);

        // Add CSP header to response
        $cspHeader = $this->cspService->buildCspHeader();

        if (config('xss-shield.csp.report_only')) {
            $response->headers->set('Content-Security-Policy-Report-Only', $cspHeader);
        } else {
            $response->headers->set('Content-Security-Policy', $cspHeader);
        }

        return $response;
    }
}
