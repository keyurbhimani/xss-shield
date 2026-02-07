<?php

namespace KD\XssShield\Tests\Unit;

use KD\XssShield\Sanitizers\HtmlSanitizer;
use Orchestra\Testbench\TestCase;

class SanitizerTest extends TestCase
{
    protected HtmlSanitizer $sanitizer;

    protected function setUp(): void
    {
        parent::setUp();
        $this->sanitizer = new HtmlSanitizer();
    }

    /** @test */
    public function it_cleans_basic_xss_attacks()
    {
        $malicious = '<script>alert("XSS")</script>';
        $cleaned = $this->sanitizer->clean($malicious, 'strict');

        $this->assertStringNotContainsString('<script>', $cleaned);
        $this->assertStringNotContainsString('alert', $cleaned);
    }

    /** @test */
    public function it_allows_safe_html_with_moderate_policy()
    {
        $safe = '<p>This is <strong>bold</strong> text</p>';
        $cleaned = $this->sanitizer->clean($safe, 'moderate');

        $this->assertStringContainsString('<p>', $cleaned);
        $this->assertStringContainsString('<strong>', $cleaned);
    }

    /** @test */
    public function it_removes_event_handlers()
    {
        $malicious = '<img src="x" onerror="alert(\'XSS\')">';
        $cleaned = $this->sanitizer->clean($malicious, 'moderate');

        $this->assertStringNotContainsString('onerror', $cleaned);
        $this->assertStringNotContainsString('alert', $cleaned);
    }

    /** @test */
    public function it_handles_arrays()
    {
        $data = [
            'name' => '<script>alert("XSS")</script>',
            'email' => 'test@example.com',
        ];

        $cleaned = $this->sanitizer->clean($data, 'strict');

        $this->assertIsArray($cleaned);
        $this->assertStringNotContainsString('<script>', $cleaned['name']);
        $this->assertEquals('test@example.com', $cleaned['email']);
    }

    /** @test */
    public function it_detects_unsafe_content()
    {
        $malicious = '<script>alert("XSS")</script>';

        $this->assertFalse($this->sanitizer->isSafe($malicious, 'strict'));
    }

    /** @test */
    public function it_detects_safe_content()
    {
        $safe = 'Hello World';

        $this->assertTrue($this->sanitizer->isSafe($safe, 'strict'));
    }

    /** @test */
    public function it_removes_obfuscated_protocols()
    {
        $malicious = '<a href="j a v a s c r i p t :alert(1)">Link</a>';
        $cleaned = $this->sanitizer->clean($malicious, 'moderate');
        $this->assertStringNotContainsString('javascript', $cleaned);
    }

    /** @test */
    public function it_blocks_unicode_range_in_css()
    {
        $cssSanitizer = new \KD\XssShield\Sanitizers\CssSanitizer();
        $malicious = 'unicode-range: U+0025;';
        $cleaned = $cssSanitizer->sanitize($malicious);
        $this->assertStringNotContainsString('unicode-range', $cleaned);
        $this->assertStringContainsString('X-', $cleaned);
    }

    /** @test */
    public function it_handles_encoded_protocols()
    {
        $malicious = '<a href="&#106;avascript:alert(1)">Link</a>';
        $cleaned = $this->sanitizer->clean($malicious, 'moderate');
        $this->assertStringNotContainsString('javascript', $cleaned);
    }

    /** @test */
    public function it_handles_slash_separated_attributes()
    {
        $malicious = '<img/src="x"/onerror="alert(1)">';
        $cleaned = $this->sanitizer->clean($malicious, 'moderate');
        $this->assertStringNotContainsString('onerror', $cleaned);
    }
}
