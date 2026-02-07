<?php

namespace KD\XssShield\Contracts;

interface DetectorInterface
{
    /**
     * Detect if the input contains XSS attack patterns.
     *
     * @param string $input
     * @return bool
     */
    public function detect(string $input): bool;

    /**
     * Get the detected attack type.
     *
     * @return string|null
     */
    public function getAttackType(): ?string;

    /**
     * Get the detected pattern.
     *
     * @return string|null
     */
    public function getPattern(): ?string;
}
