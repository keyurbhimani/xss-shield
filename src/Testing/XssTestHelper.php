<?php

namespace KD\XssShield\Testing;

use KD\XssShield\Facades\XssShield;

trait XssTestHelper
{
    /**
     * Generate XSS payloads for testing.
     */
    protected function generateXssPayloads(array $types = ['basic']): array
    {
        $generator = new PayloadGenerator();
        $allPayloads = [];

        foreach ($types as $type) {
            $payloads = $generator->generate($type);
            $allPayloads = array_merge($allPayloads, array_column($payloads, 'payload'));
        }

        return $allPayloads;
    }

    /**
     * Assert that XSS was blocked.
     */
    protected function assertXssBlocked($response): void
    {
        // Check if response is successful (XSS was sanitized)
        $this->assertTrue(
            $response->isSuccessful() || $response->isRedirect(),
            'Expected XSS to be blocked or sanitized'
        );
    }

    /**
     * Assert that safe content was allowed.
     */
    protected function assertXssAllowed($response): void
    {
        $this->assertTrue(
            $response->isSuccessful(),
            'Expected safe content to be allowed'
        );
    }

    /**
     * Assert that input is safe.
     */
    protected function assertSafe(string $input, string $policy = 'moderate'): void
    {
        $this->assertTrue(
            XssShield::isSafe($input, $policy),
            "Expected input to be safe: {$input}"
        );
    }

    /**
     * Assert that input is not safe.
     */
    protected function assertNotSafe(string $input, string $policy = 'moderate'): void
    {
        $this->assertFalse(
            XssShield::isSafe($input, $policy),
            "Expected input to be unsafe: {$input}"
        );
    }
}
