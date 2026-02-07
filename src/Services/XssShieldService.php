<?php

namespace KD\XssShield\Services;

use KD\XssShield\Contracts\SanitizerInterface;
use KD\XssShield\Sanitizers\HtmlSanitizer;
use KD\XssShield\Detectors\PatternDetector;
use KD\XssShield\Detectors\DomXssDetector;
use KD\XssShield\Detectors\PolyglotDetector;
use KD\XssShield\Detectors\CssInjectionDetector;
use Illuminate\Support\Facades\Cache;

class XssShieldService implements SanitizerInterface
{
    protected HtmlSanitizer $sanitizer;
    protected array $detectors = [];
    protected bool $cacheEnabled;
    protected string $cachePrefix;
    protected int $cacheTtl;

    public function __construct()
    {
        $this->sanitizer = new HtmlSanitizer();

        $this->cacheEnabled = config('xss-shield.performance.cache.enabled', false);
        $this->cachePrefix = config('xss-shield.performance.cache.prefix', 'xss_shield');
        $this->cacheTtl = config('xss-shield.performance.cache.ttl', 3600);
    }

    /**
     * Get or initialize detectors.
     */
    protected function getDetectors(): array
    {
        if (empty($this->detectors)) {
            $this->detectors = [
                new PatternDetector(),
                new DomXssDetector(),
                new PolyglotDetector(),
                new CssInjectionDetector(),
            ];
        }

        return $this->detectors;
    }

    /**
     * Clean the input using the specified policy.
     */
    public function clean(mixed $input, string $policy = 'moderate', array $options = []): mixed
    {
        if ($this->cacheEnabled && is_string($input)) {
            $cacheKey = $this->getCacheKey($input, $policy, $options);

            return Cache::remember($cacheKey, $this->cacheTtl, function () use ($input, $policy, $options) {
                return $this->sanitizer->clean($input, $policy, $options);
            });
        }

        return $this->sanitizer->clean($input, $policy, $options);
    }

    /**
     * Check if the input is safe.
     */
    public function isSafe(mixed $input, string $policy = 'moderate', array $options = []): bool
    {
        return $this->sanitizer->isSafe($input, $policy, $options);
    }

    /**
     * Clean HTML content.
     */
    public function cleanHtml(string $html, string $policy = 'moderate', array $options = []): string
    {
        return $this->sanitizer->cleanHtml($html, $policy, $options);
    }

    /**
     * Detect XSS patterns in input using all detectors.
     */
    public function detect(string $input): bool
    {
        foreach ($this->getDetectors() as $detector) {
            if ($detector->detect($input)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Get the detected attack type from all detectors.
     */
    public function getAttackType(): ?string
    {
        foreach ($this->getDetectors() as $detector) {
            $type = $detector->getAttackType();
            if ($type !== null) {
                return $type;
            }
        }

        return null;
    }

    /**
     * Get detailed detection results from all detectors.
     */
    public function getDetectionResults(string $input): array
    {
        $results = [];

        foreach ($this->getDetectors() as $detector) {
            if ($detector->detect($input)) {
                $results[] = [
                    'type' => $detector->getAttackType(),
                    'pattern' => $detector->getPattern(),
                    'detector' => get_class($detector),
                ];
            }
        }

        return $results;
    }

    /**
     * Sanitize request data.
     */
    public function sanitizeRequest(array $data, string $policy = 'moderate', array $excludedKeys = []): array
    {
        $sanitized = [];

        foreach ($data as $key => $value) {
            if (in_array($key, $excludedKeys)) {
                $sanitized[$key] = $value;
                continue;
            }

            $sanitized[$key] = $this->clean($value, $policy);
        }

        return $sanitized;
    }

    /**
     * Generate cache key for input.
     */
    protected function getCacheKey(string $input, string $policy, array $options): string
    {
        $optionsHash = !empty($options) ? md5(json_encode($options)) : 'default';
        // Use sha1 for slightly better collision resistance and performance in some environments
        return $this->cachePrefix . ':' . $policy . ':' . sha1($input) . ':' . $optionsHash;
    }
}
