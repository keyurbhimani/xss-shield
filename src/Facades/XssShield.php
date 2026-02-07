<?php

namespace KD\XssShield\Facades;

use Illuminate\Support\Facades\Facade;

/**
 * @method static mixed clean(mixed $input, string $policy = 'moderate', array $options = [])
 * @method static bool isSafe(mixed $input, string $policy = 'moderate', array $options = [])
 * @method static string cleanHtml(string $html, string $policy = 'moderate', array $options = [])
 * @method static bool detect(string $input)
 * @method static string|null getAttackType()
 * @method static array sanitizeRequest(array $data, string $policy = 'moderate', array $excludedKeys = [])
 *
 * @see \KD\XssShield\Services\XssShieldService
 */
class XssShield extends Facade
{
    /**
     * Get the registered name of the component.
     */
    protected static function getFacadeAccessor(): string
    {
        return 'xss-shield';
    }
}
