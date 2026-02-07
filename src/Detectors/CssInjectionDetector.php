<?php

namespace KD\XssShield\Detectors;

use KD\XssShield\Contracts\DetectorInterface;

/**
 * CSS Injection Detector - Detects CSS injection attacks
 */
class CssInjectionDetector implements DetectorInterface
{
    protected ?string $attackType = 'css_injection';
    protected ?string $pattern = null;

    protected array $dangerousPatterns = [
        '/expression\s*\(/i',
        '/@import/i',
        '/javascript:/i',
        '/vbscript:/i',
        '/data:text\/html/i',
        '/-moz-binding/i',
        '/behavior\s*:/i',
        '/url\s*\(\s*["\']?javascript:/i',
        '/url\s*\(\s*["\']?data:/i',
    ];

    /**
     * Detect CSS injection patterns.
     */
    public function detect(string $input): bool
    {
        foreach ($this->dangerousPatterns as $pattern) {
            if (preg_match($pattern, $input)) {
                $this->pattern = $pattern;
                return true;
            }
        }

        return false;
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
