<?php

namespace KD\XssShield\Detectors;

use KD\XssShield\Contracts\DetectorInterface;

class PatternDetector implements DetectorInterface
{
    protected ?string $attackType = null;
    protected ?string $pattern = null;
    protected array $patterns = [];

    public function __construct()
    {
        $this->loadPatterns();
    }

    public function detect(string $input): bool
    {
        // Combined regex for faster matching
        foreach ($this->patterns as $type => $patternList) {
            // Correctly strip delimiters and flags from each pattern
            $strippedPatterns = array_map(function($p) {
                return preg_replace('/^\/|\/[a-z]*$/i', '', $p);
            }, $patternList);
            
            $combinedPattern = '/' . implode('|', $strippedPatterns) . '/is';
            
            if (preg_match($combinedPattern, $input)) {
                $this->attackType = $type;
                $this->pattern = $combinedPattern;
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

    /**
     * Load XSS attack patterns.
     */
    protected function loadPatterns(): void
    {
        $this->patterns = [
            'script_injection' => [
                '/<script[^>]*>.*?<\/script>/is',
                '/<script[^>]*>/i',
                '/javascript:/i',
            ],
            'event_handler' => [
                '/on\w+\s*=/i',
                '/onerror\s*=/i',
                '/onload\s*=/i',
                '/onclick\s*=/i',
            ],
            'dom_xss' => [
                '/document\.cookie/i',
                '/document\.write/i',
                '/window\.location/i',
                '/document\.location/i',
            ],
            'encoded_attack' => [
                '/&#x?[0-9a-f]+;/i',
                '/%[0-9a-f]{2}/i',
            ],
            'protocol_handler' => [
                '/data:text\/html/i',
                '/vbscript:/i',
            ],
            'svg_xss' => [
                '/<svg[^>]*>/i',
                '/<foreignobject[^>]*>/i',
            ],
            'css_injection' => [
                '/expression\s*\(/i',
                '/import\s*[\'"].*?[\'"]/i',
                '/@import/i',
            ],
        ];

        // Merge with custom patterns from config if available
        if (function_exists('config')) {
            $customPatterns = config('xss-shield.blocklist.patterns', []);
            if (!empty($customPatterns)) {
                $this->patterns['custom'] = $customPatterns;
            }
        }
    }
}
