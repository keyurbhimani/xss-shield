<?php

namespace KD\XssShield\Tests\Unit;

use KD\XssShield\Detectors\PatternDetector;
use KD\XssShield\Sanitizers\HtmlSanitizer;
use KD\XssShield\Policies\PolicyManager;
use PHPUnit\Framework\TestCase;

class AttributePreservationTest extends TestCase
{
    protected HtmlSanitizer $sanitizer;

    protected function setUp(): void
    {
        parent::setUp();
        $this->sanitizer = new HtmlSanitizer();
    }

    public function test_moderate_policy_preserves_class_and_id()
    {
        $input = '<div class="container" id="main-content">Hello</div>';
        $cleaned = $this->sanitizer->clean($input, 'moderate');
        
        $this->assertStringContainsString('class="container"', $cleaned);
        $this->assertStringContainsString('id="main-content"', $cleaned);
        $this->assertStringContainsString('>Hello</div>', $cleaned);
    }

    public function test_moderate_policy_preserves_img_attributes()
    {
        $input = '<img src="image.jpg" alt="Test Image" width="100" height="100">';
        $cleaned = $this->sanitizer->clean($input, 'moderate');

        $this->assertStringContainsString('src="image.jpg"', $cleaned);
        $this->assertStringContainsString('alt="Test Image"', $cleaned);
        // Note: Attribute order is not guaranteed, so we check existence
    }

    public function test_moderate_policy_removes_dangerous_attributes()
    {
        $input = '<div class="container" onclick="alert(1)">Click me</div>';
        $cleaned = $this->sanitizer->clean($input, 'moderate');

        $this->assertStringContainsString('class="container"', $cleaned);
        $this->assertStringNotContainsString('onclick', $cleaned);
        $this->assertStringContainsString('>Click me</div>', $cleaned);
    }
    
    public function test_relaxed_policy_allows_style()
    {
         // Relaxed allows '*' attributes except 'on*'
         $input = '<span style="color: red;">Red Text</span>';
         $cleaned = $this->sanitizer->clean($input, 'relaxed');
         
         $this->assertStringContainsString('style="color: red;"', $cleaned);
    }
}
