<?php

use KD\XssShield\Facades\XssShield;

if (!function_exists('xss_clean')) {
    /**
     * Clean input using XSS Shield.
     *
     * @param mixed $input
     * @param string $policy
     * @param array $options
     * @return mixed
     */
    function xss_clean(mixed $input, string $policy = 'moderate', array $options = []): mixed
    {
        return XssShield::clean($input, $policy, $options);
    }
}

if (!function_exists('xss_clean_html')) {
    /**
     * Clean HTML content using XSS Shield.
     *
     * @param string $html
     * @param string $policy
     * @param array $options
     * @return string
     */
    function xss_clean_html(string $html, string $policy = 'moderate', array $options = []): string
    {
        return XssShield::cleanHtml($html, $policy, $options);
    }
}

if (!function_exists('xss_safe')) {
    /**
     * Check if input is safe from XSS.
     *
     * @param mixed $input
     * @param string $policy
     * @param array $options
     * @return bool
     */
    function xss_safe(mixed $input, string $policy = 'moderate', array $options = []): bool
    {
        return XssShield::isSafe($input, $policy, $options);
    }
}

if (!function_exists('csp_nonce')) {
    /**
     * Get the CSP nonce for inline scripts/styles.
     *
     * @return string
     */
    function csp_nonce(): string
    {
        return app(\KD\XssShield\Services\CspService::class)->getNonce();
    }
}
