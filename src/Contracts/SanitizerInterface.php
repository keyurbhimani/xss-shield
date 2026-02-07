<?php

namespace KD\XssShield\Contracts;

interface SanitizerInterface
{
    /**
     * Clean the input using the specified policy.
     *
     * @param mixed $input
     * @param string $policy
     * @param array $options
     * @return mixed
     */
    public function clean(mixed $input, string $policy = 'moderate', array $options = []): mixed;

    /**
     * Check if the input is safe.
     *
     * @param mixed $input
     * @param string $policy
     * @param array $options
     * @return bool
     */
    public function isSafe(mixed $input, string $policy = 'moderate', array $options = []): bool;

    /**
     * Clean HTML content.
     *
     * @param string $html
     * @param string $policy
     * @param array $options
     * @return string
     */
    public function cleanHtml(string $html, string $policy = 'moderate', array $options = []): string;
}
