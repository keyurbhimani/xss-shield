<?php

namespace KD\XssShield\Detectors;

use KD\XssShield\Contracts\DetectorInterface;

/**
 * Polyglot Detector - Detects polyglot XSS payloads
 */
class PolyglotDetector implements DetectorInterface
{
    protected ?string $attackType = 'polyglot_xss';
    protected ?string $pattern = null;

    protected array $polyglotIndicators = [
        // Multiple context indicators in one payload
        '/<[^>]*on\w+\s*=.*?>/i',  // HTML with event handler
        '/javascript:.*?<.*?>/i',   // JavaScript protocol with HTML
        '/<!--.*?<script/i',        // Comment with script
        '/<svg.*?<script/i',        // SVG with script
        '/\{.*?<.*?\}/i',           // Template syntax with HTML
        '/<.*?javascript:/i',       // HTML with JavaScript protocol
        '/data:text\/html.*?<script/i', // Data URI with script
    ];

    /**
     * Detect polyglot XSS patterns.
     */
    public function detect(string $input): bool
    {
        // Check for multiple encoding layers
        if ($this->hasMultipleEncodings($input)) {
            $this->pattern = 'multiple_encodings';
            return true;
        }

        // Check for polyglot indicators
        foreach ($this->polyglotIndicators as $pattern) {
            if (preg_match($pattern, $input)) {
                $this->pattern = $pattern;
                return true;
            }
        }

        // Check for mixed contexts (HTML + JavaScript + CSS)
        if ($this->hasMixedContexts($input)) {
            $this->pattern = 'mixed_contexts';
            return true;
        }

        return false;
    }

    /**
     * Check if input has multiple encoding layers.
     */
    protected function hasMultipleEncodings(string $input): bool
    {
        $hasHtmlEntities = preg_match('/&#?\w+;/', $input);
        $hasUrlEncoding = preg_match('/%[0-9a-f]{2}/i', $input);
        $hasUnicodeEscape = preg_match('/\\\\u[0-9a-f]{4}/i', $input);

        $encodingCount = (int) $hasHtmlEntities + (int) $hasUrlEncoding + (int) $hasUnicodeEscape;

        return $encodingCount >= 2;
    }

    /**
     * Check if input has mixed contexts.
     */
    protected function hasMixedContexts(string $input): bool
    {
        $hasHtml = preg_match('/<[a-z][\s\S]*>/i', $input);
        $hasJavaScript = preg_match('/(javascript:|<script|eval\(|alert\()/i', $input);
        $hasCss = preg_match('/(style\s*=|<style|expression\()/i', $input);

        $contextCount = (int) $hasHtml + (int) $hasJavaScript + (int) $hasCss;

        return $contextCount >= 2;
    }

    /**
     * Get the detected attack type.
     */
    public function getAttackType(): ?string
    {
        return $this->attackType;
    }

    /**
     * Get the detected pattern.
     */
    public function getPattern(): ?string
    {
        return $this->pattern;
    }
}
