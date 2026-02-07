<?php

namespace KD\XssShield\Services;

use Illuminate\Support\Str;

class CspService
{
    protected ?string $nonce = null;

    /**
     * Generate a new nonce.
     */
    public function generateNonce(): string
    {
        if (config('xss-shield.csp.nonce_regenerate') || $this->nonce === null) {
            $this->nonce = base64_encode(Str::random(16));
        }

        return $this->nonce;
    }

    /**
     * Get the current nonce.
     */
    public function getNonce(): string
    {
        if ($this->nonce === null) {
            $this->generateNonce();
        }

        return $this->nonce;
    }

    /**
     * Build CSP header string.
     */
    public function buildCspHeader(): string
    {
        $directives = config('xss-shield.csp.directives', []);
        $parts = [];

        foreach ($directives as $directive => $values) {
            if (!is_array($values)) {
                $values = [$values];
            }

            // Replace 'nonce' placeholder with actual nonce
            $values = array_map(function ($value) {
                if ($value === "'nonce'") {
                    return "'nonce-" . $this->getNonce() . "'";
                }
                return $value;
            }, $values);

            $parts[] = $directive . ' ' . implode(' ', $values);
        }

        return implode('; ', $parts);
    }

    /**
     * Add a directive to CSP.
     */
    public function addDirective(string $directive, array $values): void
    {
        $directives = config('xss-shield.csp.directives', []);
        $directives[$directive] = $values;
        config(['xss-shield.csp.directives' => $directives]);
    }
}
