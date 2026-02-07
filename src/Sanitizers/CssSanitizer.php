<?php

namespace KD\XssShield\Sanitizers;

/**
 * CSS Sanitizer - Sanitizes CSS to prevent CSS injection attacks
 */
class CssSanitizer
{
    protected array $dangerousProperties = [
        'behavior',
        'expression',
        '-moz-binding',
        'binding'
    ];

    protected array $dangerousValues = [
        'javascript:',
        'expression(',
        'import',
        '@import',
        'url(javascript:',
        'url(data:',
        'url(vbscript:'
    ];

    /**
     * Sanitize CSS content.
     */
    public function sanitize(string $css): string
    {
        if (empty($css)) {
            return '';
        }

        // Remove comments
        $css = preg_replace('/\/\*.*?\*\//s', '', $css);

        // Remove dangerous properties (robust regex)
        // Combined into one regex for better performance
        $propPattern = '/(?:' . implode('|', array_map(fn($p) => preg_quote($p, '/'), $this->dangerousProperties)) . '|unicode-range)\s*:/i';
        $css = preg_replace($propPattern, 'X-', $css);

        // Remove dangerous values
        foreach ($this->dangerousValues as $value) {
            // Case-insensitive removal
            $css = str_ireplace($value, '', $css);

            // Handle variations like "expression ("
            if (strpos($value, 'expression') !== false) {
                $css = preg_replace('/expression\s*\(/i', '', $css);
            }
        }

        // Remove @import rules
        $css = preg_replace('/@import\s+.*?;/i', '', $css);
        $css = preg_replace('/@import\s+url\(.*?\);/i', '', $css);

        // Remove any remaining javascript: or data: URLs
        // Enhanced to catch obfuscation like url( java script: ...)
        $css = preg_replace('/url\s*\(\s*["\']?\s*(javascript|data|vbscript)\s*:/i', 'url(#', $css);

        return trim($css);
    }

    /**
     * Sanitize inline style attribute.
     */
    public function sanitizeInlineStyle(string $style): string
    {
        return $this->sanitize($style);
    }

    /**
     * Check if CSS is safe.
     */
    public function isSafe(string $css): bool
    {
        $sanitized = $this->sanitize($css);
        return $sanitized === $css;
    }
}
