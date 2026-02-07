<?php

namespace KD\XssShield\Sanitizers;

/**
 * JSON Sanitizer - Sanitizes JSON data to prevent XSS
 */
class JsonSanitizer
{
    protected HtmlSanitizer $htmlSanitizer;

    public function __construct()
    {
        $this->htmlSanitizer = new HtmlSanitizer();
    }

    /**
     * Sanitize JSON data.
     */
    public function sanitize(string $json, string $policy = 'moderate'): string
    {
        // Decode JSON
        $data = json_decode($json, true);

        if (json_last_error() !== JSON_ERROR_NONE) {
            return $json; // Return original if not valid JSON
        }

        // Sanitize the data
        $sanitized = $this->sanitizeData($data, $policy);

        // Encode back to JSON
        // JSON_HEX_TAG ensures < and > are encoded as \u003C and \u003E,
        // preventing script tag breakout: </script>
        $flags = JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES |
            JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT;

        return json_encode($sanitized, $flags);
    }

    /**
     * Recursively sanitize data.
     */
    protected function sanitizeData(mixed $data, string $policy): mixed
    {
        if (is_array($data)) {
            return array_map(fn($item) => $this->sanitizeData($item, $policy), $data);
        }

        if (is_string($data)) {
            return $this->htmlSanitizer->clean($data, $policy);
        }

        return $data;
    }
}
