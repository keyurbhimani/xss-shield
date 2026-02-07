<?php

namespace KD\XssShield\Validation\Rules;

use Illuminate\Contracts\Validation\Rule;
use KD\XssShield\Facades\XssShield;

class XssProtectionRule implements Rule
{
    protected string $policy;
    protected array $options;

    public function __construct(string $policy = 'moderate', array $options = [])
    {
        $this->policy = $policy;
        $this->options = $options;
    }

    /**
     * Determine if the validation rule passes.
     */
    public function passes($attribute, $value): bool
    {
        return XssShield::isSafe($value, $this->policy, $this->options);
    }

    /**
     * Get the validation error message.
     */
    public function message(): string
    {
        return 'The :attribute contains potentially malicious content.';
    }
}
