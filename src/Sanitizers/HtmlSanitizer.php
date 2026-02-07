<?php

namespace KD\XssShield\Sanitizers;

use KD\XssShield\Contracts\SanitizerInterface;
use KD\XssShield\Policies\PolicyManager;

class HtmlSanitizer implements SanitizerInterface
{
    protected PolicyManager $policyManager;

    // Dangerous HTML tags that should always be removed
    protected array $dangerousTags = [
        'script',
        'iframe',
        'object',
        'embed',
        'applet',
        'meta',
        'link',
        'style',
        'form',
        'input',
        'button',
        'textarea',
        'base',
        'frame',
        'frameset',
        'bgsound',
        'layer'
    ];

    // Dangerous attributes that should always be removed
    protected array $dangerousAttributes = [
        'onload',
        'onerror',
        'onclick',
        'onmouseover',
        'onmouseout',
        'onmousemove',
        'onmouseenter',
        'onmouseleave',
        'onfocus',
        'onblur',
        'onchange',
        'onsubmit',
        'onkeydown',
        'onkeyup',
        'onkeypress',
        'ondblclick',
        'oncontextmenu',
        'oninput',
        'onpaste',
        'oncopy',
        'oncut',
        'ondrag',
        'ondrop',
        'onscroll',
        'onwheel',
        'onresize',
        'formaction',
        'form',
        'xmlns',
        'xlink:href'
    ];

    // Dangerous protocols
    protected array $dangerousProtocols = [
        'javascript:',
        'data:',
        'vbscript:',
        'file:',
        'about:'
    ];

    public function __construct()
    {
        $this->policyManager = new PolicyManager();
    }

    /**
     * Clean the input using the specified policy.
     */
    public function clean(mixed $input, string $policy = 'moderate', array $options = []): mixed
    {
        if (is_array($input)) {
            return array_map(fn($item) => $this->clean($item, $policy, $options), $input);
        }

        if (!is_string($input)) {
            return $input;
        }

        return $this->cleanHtml($input, $policy, $options);
    }

    /**
     * Check if the input is safe.
     */
    public function isSafe(mixed $input, string $policy = 'moderate', array $options = []): bool
    {
        if (!is_string($input)) {
            return true;
        }

        $cleaned = $this->clean($input, $policy, $options);
        return $cleaned === $input;
    }

    /**
     * Clean HTML content.
     */
    public function cleanHtml(string $html, string $policy = 'moderate', array $options = []): string
    {
        if (empty($html)) {
            return $html;
        }

        $policyConfig = $this->policyManager->getPolicy($policy);

        // Merge options with policy config
        if (!empty($options['allow'])) {
            $policyConfig['allowed_tags'] = array_merge(
                $policyConfig['allowed_tags'] ?? [],
                $options['allow']
            );
        }

        // Apply sanitization based on policy
        return $this->sanitize($html, $policyConfig);
    }

    /**
     * Main sanitization method.
     */
    protected function sanitize(string $html, array $config): string
    {
        // Step 1: Decode HTML entities to prevent double encoding bypass
        $html = html_entity_decode($html, ENT_QUOTES | ENT_HTML5, 'UTF-8');

        // Step 2: Remove null bytes and other dangerous characters
        $html = $this->removeNullBytes($html);

        // Step 3: Remove dangerous protocols
        $html = $this->removeDangerousProtocols($html);

        // Step 3.5: Always remove content of script, style and other executable tags
        // This is necessary because strip_tags() might leave the content of these tags
        $html = $this->removeDangerousContent($html);

        // Step 4: Remove or sanitize tags based on policy
        if ($config['strip_tags'] ?? false) {
            // Strict mode: strip all tags except allowed
            $allowedTags = $this->buildAllowedTagsString($config['allowed_tags'] ?? []);
            $html = strip_tags($html, $allowedTags);
        } else {
            // Moderate/Relaxed mode: remove dangerous tags and attributes
            $html = $this->removeDangerousTags($html, $config);
            $html = $this->removeDangerousAttributes($html, $config);
        }

        // Step 5: Remove event handlers
        $html = $this->removeEventHandlers($html);

        // Step 6: Sanitize attributes
        $html = $this->sanitizeAttributes($html, $config);

        // Step 7: Final cleanup
        $html = $this->finalCleanup($html);

        return $html;
    }

    /**
     * Remove null bytes and control characters.
     */
    protected function removeNullBytes(string $html): string
    {
        // Remove null bytes
        $html = str_replace("\0", '', $html);

        // Remove other control characters except newlines and tabs
        $html = preg_replace('/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/', '', $html);

        return $html;
    }

    /**
     * Remove dangerous protocols from URLs.
     */
    protected function removeDangerousProtocols(string $html): string
    {
        // Faster check for presence of any dangerous protocol indicators
        if (!preg_match('/(?:javascript|data|vbscript|file|about|expression)\s*[:(]/i', $html)) {
            return $html;
        }

        $dangerousProtocols = ['javascript', 'vbscript', 'data', 'file', 'about', 'expression'];

        foreach ($dangerousProtocols as $protocol) {
            // Case-insensitive removal only when followed by a colon or encoded variants
            // We use lookaround or specific context to avoid stripping normal words in text
            // [Optimization] Combined protocol string with optional spaces and colon
            $p = implode('\s*', str_split(preg_quote($protocol, '/')));
            
            // Remove protocol: (with optional spaces)
            $html = preg_replace('/' . $p . '\s*:/i', 'X-' . $protocol . ':', $html);
            
            // Remove from URL encoded and entity encoded contexts if they lead to execution
            $html = str_ireplace(rawurlencode($protocol) . ':', 'X-protocol:', $html);
        }

        return $html;
    }

    /**
     * Remove content of dangerous tags (script, style, etc).
     */
    protected function removeDangerousContent(string $html): string
    {
        $tagsToRemove = ['script', 'style', 'iframe', 'object', 'embed', 'applet', 'frameset', 'frame', 'legacy'];

        foreach ($tagsToRemove as $tag) {
            $html = preg_replace(
                '/<' . $tag . '\b[^>]*>.*?<\/' . $tag . '>/is',
                '',
                $html
            );
            // Also handle self-closing or malformed
            $html = preg_replace('/<' . $tag . '\b[^>]*\/?>/is', '', $html);
        }

        return $html;
    }

    /**
     * Remove dangerous HTML tags.
     */
    protected function removeDangerousTags(string $html, array $config): string
    {
        $allowedTags = $config['allowed_tags'] ?? [];

        // Build list of tags to remove
        $tagsToRemove = $this->dangerousTags;

        // If policy specifies blocked tags, add them
        if (!empty($config['blocked_tags'])) {
            $tagsToRemove = array_merge($tagsToRemove, $config['blocked_tags']);
        }

        // Remove allowed tags from removal list
        $tagsToRemove = array_diff($tagsToRemove, $allowedTags);

        // Remove each dangerous tag
        foreach ($tagsToRemove as $tag) {
            // Remove opening and closing tags with any attributes
            $html = preg_replace(
                '/<' . preg_quote($tag, '/') . '\b[^>]*>.*?<\/' . preg_quote($tag, '/') . '>/is',
                '',
                $html
            );

            // Remove self-closing tags
            $html = preg_replace(
                '/<' . preg_quote($tag, '/') . '\b[^>]*\/?>/is',
                '',
                $html
            );
        }

        return $html;
    }

    /**
     * Remove dangerous attributes and event handlers from HTML tags.
     * Combined for performance optimization.
     */
    protected function removeDangerousAttributes(string $html, array $config): string
    {
        // Combined regex for all dangerous attributes and event handlers
        // This is much faster than multiple preg_replace calls
        // [Optimization] Added [\s/] to handle bypasses like <img/onload=...>
        $attrs = array_merge($this->dangerousAttributes, ['on\w+']);
        $pattern = '/[\s\/]+(?:' . implode('|', $attrs) . ')\s*=\s*(?:["\'][^"\']*["\']|[^>\s\/]+)/i';
        
        return preg_replace($pattern, '', $html);
    }

    /**
     * Remove event handlers.
     */
    protected function removeEventHandlers(string $html): string
    {
        // Remove inline event handlers
        $html = preg_replace('/\bon\w+\s*=\s*["\'][^"\']*["\']/i', '', $html);
        $html = preg_replace('/\bon\w+\s*=\s*[^>\s]+/i', '', $html);

        return $html;
    }

    /**
     * Sanitize attributes based on policy.
     */
    protected function sanitizeAttributes(string $html, array $config): string
    {
        $allowedAttributes = $config['allowed_attributes'] ?? [];
        $allowedProtocols = $config['allowed_protocols'] ?? ['http', 'https', 'mailto'];

        // If no specific allowed attributes, return as is
        if (empty($allowedAttributes)) {
            return $html;
        }

        // Parse and sanitize each tag
        $html = preg_replace_callback(
            '/<(\w+)([^>]*)>/i',
            function ($matches) use ($allowedAttributes, $allowedProtocols) {
                $tag = strtolower($matches[1]);
                $attributes = $matches[2];

                // Get allowed attributes for this tag
                $tagAllowedAttrs = $allowedAttributes[$tag] ?? $allowedAttributes['global'] ?? [];

                if (empty($tagAllowedAttrs)) {
                    return '<' . $tag . '>';
                }

                // Parse and filter attributes
                $cleanAttributes = $this->filterAttributes($attributes, $tagAllowedAttrs, $allowedProtocols);

                return '<' . $tag . $cleanAttributes . '>';
            },
            $html
        );

        return $html;
    }

    /**
     * Filter attributes based on allowed list.
     */
    protected function filterAttributes(string $attributes, array $allowedAttrs, array $allowedProtocols): string
    {
        if (empty($attributes)) {
            return '';
        }

        // Parse attributes
        preg_match_all('/(\w+)\s*=\s*["\']?([^"\'>\s]+)["\']?/i', $attributes, $matches, PREG_SET_ORDER);

        $cleanAttrs = [];
        foreach ($matches as $match) {
            $attrName = strtolower($match[1]);
            $attrValue = $match[2];

            // Check if attribute is allowed
            if (in_array($attrName, $allowedAttrs) || in_array('*', $allowedAttrs)) {
                // Sanitize attribute value
                $attrValue = $this->sanitizeAttributeValue($attrValue, $attrName, $allowedProtocols);

                if ($attrValue !== null) {
                    $cleanAttrs[] = $attrName . '="' . htmlspecialchars($attrValue, ENT_QUOTES, 'UTF-8') . '"';
                }
            }
        }

        return empty($cleanAttrs) ? '' : ' ' . implode(' ', $cleanAttrs);
    }

    /**
     * Sanitize attribute value.
     */
    protected function sanitizeAttributeValue(string $value, string $attrName, array $allowedProtocols): ?string
    {
        // For URL attributes, check protocol
        if (in_array($attrName, ['href', 'src', 'action', 'formaction', 'data'])) {
            // Check if URL has a protocol
            if (preg_match('/^([a-z]+):/i', $value, $matches)) {
                $protocol = strtolower($matches[1]);

                // If protocol is not allowed, reject the value
                if (!in_array($protocol, $allowedProtocols)) {
                    return null;
                }
            }
        }

        // Remove any remaining dangerous patterns
        foreach ($this->dangerousProtocols as $protocol) {
            if (stripos($value, $protocol) !== false) {
                return null;
            }
        }

        return $value;
    }

    /**
     * Final cleanup of the HTML.
     */
    protected function finalCleanup(string $html): string
    {
        // Remove any remaining script tags that might have been obfuscated
        $html = preg_replace('/<script\b[^>]*>.*?<\/script>/is', '', $html);

        // Remove comments that might contain malicious code
        $html = preg_replace('/<!--.*?-->/s', '', $html);

        // Normalize whitespace
        $html = preg_replace('/\s+/', ' ', $html);

        return trim($html);
    }

    /**
     * Build allowed tags string for strip_tags function.
     */
    protected function buildAllowedTagsString(array $allowedTags): string
    {
        if (empty($allowedTags)) {
            return '';
        }

        $tags = [];
        foreach ($allowedTags as $tag) {
            if ($tag !== '*' && !str_starts_with($tag, '-')) {
                $tags[] = '<' . $tag . '>';
            }
        }

        return implode('', $tags);
    }
}
