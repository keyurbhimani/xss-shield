<?php

namespace KD\XssShield\Policies;

use KD\XssShield\Contracts\PolicyInterface;

class PolicyManager
{
    protected array $policies = [];

    public function __construct()
    {
        $this->loadPolicies();
    }

    /**
     * Load policies from configuration or use defaults.
     */
    protected function loadPolicies(): void
    {
        // Try to load from config if available (Laravel environment)
        if (function_exists('config')) {
            $this->policies = config('xss-shield.policies', $this->getDefaultPolicies());
        } else {
            // Use default policies for standalone usage
            $this->policies = $this->getDefaultPolicies();
        }
    }

    /**
     * Get default policies.
     */
    protected function getDefaultPolicies(): array
    {
        return [
            'strict' => [
                'strip_tags' => true,
                'allowed_tags' => ['b', 'i', 'br', 'strong', 'em'],
                'allowed_attributes' => [],
                'allowed_protocols' => [],
            ],
            'moderate' => [
                'strip_tags' => false,
                'allowed_tags' => ['p', 'div', 'span', 'b', 'i', 'strong', 'em', 'a', 'ul', 'ol', 'li', 'br', 'h1', 'h2', 'h3', 'h4', 'h5', 'h6', 'img', 'blockquote', 'pre', 'code'],
                'allowed_attributes' => [
                    'global' => ['class', 'id', 'title', 'data-*'],
                    'a' => ['href', 'target', 'rel'],
                    'img' => ['src', 'alt', 'width', 'height'],
                ],
                'allowed_protocols' => ['http', 'https', 'mailto'],
                'blocked_tags' => ['script', 'iframe', 'object', 'embed', 'style'],
            ],
            'relaxed' => [
                'strip_tags' => false,
                'allowed_tags' => ['*', '-script', '-object', '-embed', '-iframe'],
                'allowed_attributes' => ['*', '-on*'], // Allow all except event handlers
                'allowed_protocols' => ['http', 'https', 'mailto', 'tel', 'ftp'],
                'blocked_tags' => ['script', 'object', 'embed', 'iframe'],
            ],
        ];
    }

    /**
     * Get a policy by name.
     */
    public function getPolicy(string $name): array
    {
        if (!isset($this->policies[$name])) {
            // Return default moderate policy if not found
            return $this->policies['moderate'] ?? [];
        }

        return $this->policies[$name];
    }

    /**
     * Register a custom policy.
     */
    public function registerPolicy(string $name, array $config): void
    {
        $this->policies[$name] = $config;
    }

    /**
     * Check if a policy exists.
     */
    public function hasPolicy(string $name): bool
    {
        return isset($this->policies[$name]);
    }

    /**
     * Get all policies.
     */
    public function getAllPolicies(): array
    {
        return $this->policies;
    }
}
