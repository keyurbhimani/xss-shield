<?php

namespace KD\XssShield\Sanitizers;

/**
 * URL Sanitizer - Sanitizes URLs to prevent XSS attacks
 */
class UrlSanitizer
{
    protected array $allowedProtocols = ['http', 'https', 'mailto', 'tel', 'ftp'];
    protected array $dangerousProtocols = ['javascript', 'data', 'vbscript', 'file', 'about'];

    /**
     * Sanitize a URL.
     */
    public function sanitize(string $url, ?array $allowedProtocols = null): string
    {
        if (empty($url)) {
            return '';
        }

        $allowedProtocols = $allowedProtocols ?? $this->allowedProtocols;

        // remove whitespace from start/end
        $url = trim($url);

        // Normalize for checking (remove tabs, newlines, etc from start of string)
        // This prevents hiding protocols like "j\navascript:"
        $normalizedUrl = preg_replace('/[\x00-\x20]+/', '', $url);

        // Check for dangerous protocols using robust regex
        // This is combined into one regex for better performance
        $protocolPattern = '/^(' . implode('|', array_map(fn($p) => preg_quote($p, '/'), $this->dangerousProtocols)) . ')\s*:/i';
        
        if (preg_match($protocolPattern, $normalizedUrl) || preg_match($protocolPattern, $url)) {
            return '';
        }

        // Remove control characters for parse_url
        $cleanUrl = preg_replace('/[\x00-\x1F\x7F]/', '', $url);

        // Check for dangerous protocols existing anywhere with a colon
        // This catches "javascript:alert(1)" even if parse_url fails
        foreach ($this->dangerousProtocols as $protocol) {
            if (stripos($cleanUrl, $protocol . ':') === 0) {
                return '';
            }
        }

        // Parse URL
        $parsed = parse_url($url);

        if ($parsed === false) {
            return '';
        }

        // If URL has a scheme, validate it
        if (isset($parsed['scheme'])) {
            $scheme = strtolower($parsed['scheme']);

            if (!in_array($scheme, $allowedProtocols)) {
                return '';
            }
        }

        // Rebuild URL to ensure it's properly formatted
        return $this->buildUrl($parsed);
    }

    /**
     * Build URL from parsed components.
     */
    protected function buildUrl(array $parsed): string
    {
        $url = '';

        if (isset($parsed['scheme'])) {
            $url .= $parsed['scheme'] . '://';
        }

        if (isset($parsed['user'])) {
            $url .= $parsed['user'];
            if (isset($parsed['pass'])) {
                $url .= ':' . $parsed['pass'];
            }
            $url .= '@';
        }

        if (isset($parsed['host'])) {
            $url .= $parsed['host'];
        }

        if (isset($parsed['port'])) {
            $url .= ':' . $parsed['port'];
        }

        if (isset($parsed['path'])) {
            $url .= $parsed['path'];
        }

        if (isset($parsed['query'])) {
            $url .= '?' . $parsed['query'];
        }

        if (isset($parsed['fragment'])) {
            $url .= '#' . $parsed['fragment'];
        }

        return $url;
    }

    /**
     * Check if URL is safe.
     */
    public function isSafe(string $url, ?array $allowedProtocols = null): bool
    {
        $sanitized = $this->sanitize($url, $allowedProtocols);
        return $sanitized === $url || (!empty($sanitized) && $sanitized !== '');
    }
}
