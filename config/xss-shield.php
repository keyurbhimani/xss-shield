<?php

return [
    /*
    |--------------------------------------------------------------------------
    | XSS Shield Protection Layers
    |--------------------------------------------------------------------------
    |
    | Configure which protection layers should be enabled.
    |
    */
    'protection_layers' => [
        'input_sanitization' => true,
        'output_encoding' => true,
        'dom_protection' => true,
        'pattern_detection' => [
            'enabled' => true,
            'patterns' => 'comprehensive', // basic, moderate, comprehensive
            'auto_update' => false,
        ],
    ],

    /*
    |--------------------------------------------------------------------------
    | Default Policy
    |--------------------------------------------------------------------------
    |
    | The default sanitization policy to use when none is specified.
    | Options: strict, moderate, relaxed, custom
    |
    */
    'default_policy' => 'moderate',

    /*
    |--------------------------------------------------------------------------
    | Sanitization Policies
    |--------------------------------------------------------------------------
    |
    | Define sanitization policies for different contexts.
    |
    */
    'policies' => [
        'strict' => [
            'allowed_tags' => ['b', 'i', 'br'],
            'allowed_attributes' => [],
            'allowed_protocols' => [],
            'strip_tags' => true,
        ],
        'moderate' => [
            'allowed_tags' => ['p', 'div', 'span', 'b', 'i', 'strong', 'em', 'a', 'ul', 'ol', 'li', 'br', 'h1', 'h2', 'h3'],
            'allowed_attributes' => [
                'a' => ['href', 'title', 'target'],
                'global' => ['class', 'id'],
            ],
            'allowed_protocols' => ['http', 'https', 'mailto'],
            'strip_tags' => false,
        ],
        'relaxed' => [
            'allowed_tags' => ['*', '-script', '-object', '-embed', '-applet'],
            'allowed_attributes' => ['*', '-on*'],
            'allowed_protocols' => ['http', 'https', 'mailto'],
            'allowed_domains' => [
                'iframe' => ['youtube.com', 'vimeo.com', 'youtu.be'],
            ],
        ],
    ],

    /*
    |--------------------------------------------------------------------------
    | Advanced Attack Vectors
    |--------------------------------------------------------------------------
    |
    | Enable detection for advanced XSS attack vectors.
    |
    */
    'advanced_vectors' => [
        'dom_xss' => true,
        'mutation_xss' => true,
        'polyglot_detection' => true,
        'css_injection' => true,
        'svg_xss' => true,
        'protocol_handlers' => ['javascript', 'data', 'vbscript'],
        'template_injection' => true,
        'crlf_injection' => true,
    ],

    /*
    |--------------------------------------------------------------------------
    | Content Security Policy (CSP)
    |--------------------------------------------------------------------------
    |
    | Configure CSP headers and nonce generation.
    |
    */
    'csp' => [
        'enabled' => false,
        'report_only' => false,
        'report_uri' => '/csp-violation-report',
        'directives' => [
            'default-src' => ["'self'"],
            'script-src' => ["'self'", "'nonce'"],
            'style-src' => ["'self'", "'nonce'"],
            'img-src' => ["'self'", 'data:', 'https:'],
            'font-src' => ["'self'", 'https://fonts.gstatic.com'],
            'connect-src' => ["'self'"],
            'frame-ancestors' => ["'none'"],
        ],
        'auto_nonce' => true,
        'nonce_regenerate' => true,
    ],

    /*
    |--------------------------------------------------------------------------
    | Logging Configuration
    |--------------------------------------------------------------------------
    |
    | Configure logging for XSS attacks and sanitization actions.
    |
    */
    'logging' => [
        'enabled' => true,
        'level' => 'all', // none, critical, all
        'drivers' => ['database'], // database, file, redis
        'retention_days' => 90,
        'capture_payload' => true,
        'capture_user' => true,
        'capture_ip' => true,
        'capture_user_agent' => true,
        'anonymize_ip' => false,
        'batch_insert' => true,
    ],

    /*
    |--------------------------------------------------------------------------
    | Performance Configuration
    |--------------------------------------------------------------------------
    |
    | Configure caching and performance optimization.
    |
    */
    'performance' => [
        'cache' => [
            'enabled' => true,
            'driver' => env('XSS_CACHE_DRIVER', 'file'),
            'ttl' => 3600,
            'prefix' => 'xss_shield',
        ],
        'async' => [
            'enabled' => false,
            'threshold' => 100,
        ],
        'queue' => [
            'enabled' => false,
            'connection' => 'default',
            'queue' => 'xss-processing',
        ],
        'lazy_evaluation' => true,
        'profile' => env('APP_DEBUG', false),
    ],

    /*
    |--------------------------------------------------------------------------
    | Threat Intelligence
    |--------------------------------------------------------------------------
    |
    | Configure threat intelligence feeds and updates.
    |
    */
    'threat_intelligence' => [
        'enabled' => false,
        'feeds' => [
            'owasp' => false,
            'community' => [
                'enabled' => false,
                'share_anonymous_data' => false,
            ],
        ],
        'update_frequency' => 'daily',
        'auto_update' => false,
    ],

    /*
    |--------------------------------------------------------------------------
    | Allowlist/Blocklist
    |--------------------------------------------------------------------------
    |
    | Global allowlist and blocklist configuration.
    |
    */
    'allowlist' => [
        'tags' => [],
        'attributes' => [],
        'protocols' => ['http', 'https', 'mailto'],
        'domains' => [
            'media' => [],
            'images' => [],
        ],
        'css_properties' => ['color', 'background-color', 'font-size', 'margin', 'padding', 'text-align'],
    ],

    'blocklist' => [
        'tags' => ['script', 'object', 'embed', 'applet'],
        'attributes' => ['on*', 'formaction', 'form'],
        'protocols' => ['javascript', 'data', 'vbscript'],
        'patterns' => [
            '/eval\s*\(/i',
            '/alert\s*\(/i',
            '/document\.cookie/i',
            '/window\.location/i',
        ],
    ],

    /*
    |--------------------------------------------------------------------------
    | Excluded Routes
    |--------------------------------------------------------------------------
    |
    | Routes that should be excluded from XSS protection.
    |
    */
    'excluded_routes' => [
        // 'api/webhook/*',
    ],

    /*
    |--------------------------------------------------------------------------
    | Excluded Keys
    |--------------------------------------------------------------------------
    |
    | Request keys that should be excluded from sanitization.
    |
    */
    'excluded_keys' => [
        '_token',
        '_method',
        'password',
        'password_confirmation',
    ],

    /*
    |--------------------------------------------------------------------------
    | Dashboard Configuration
    |--------------------------------------------------------------------------
    |
    | Configure the XSS Shield dashboard.
    |
    */
    'dashboard' => [
        'enabled' => true,
        'route_prefix' => 'xss-shield',
        'middleware' => ['web', 'auth'],
    ],
];
