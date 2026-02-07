<?php

namespace KD\XssShield\Detectors;

use KD\XssShield\Contracts\DetectorInterface;

/**
 * DOM XSS Detector - Detects DOM-based XSS patterns
 */
class DomXssDetector implements DetectorInterface
{
    protected ?string $attackType = 'dom_xss';
    protected ?string $pattern = null;

    protected array $dangerousPatterns = [
        '/document\.cookie/i',
        '/document\.write/i',
        '/document\.writeln/i',
        '/window\.location/i',
        '/document\.location/i',
        '/document\.URL/i',
        '/document\.documentURI/i',
        '/document\.baseURI/i',
        '/location\.href/i',
        '/location\.search/i',
        '/location\.hash/i',
        '/eval\s*\(/i',
        '/setTimeout\s*\(/i',
        '/setInterval\s*\(/i',
        '/Function\s*\(/i',
        '/innerHTML\s*=/i',
        '/outerHTML\s*=/i',
        '/document\.domain/i',
    ];

    /**
     * Detect DOM-based XSS patterns.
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
