<?php

namespace KD\XssShield\Contracts;

interface PolicyInterface
{
    /**
     * Get the policy configuration.
     *
     * @return array
     */
    public function getConfig(): array;

    /**
     * Get allowed tags.
     *
     * @return array
     */
    public function getAllowedTags(): array;

    /**
     * Get allowed attributes.
     *
     * @return array
     */
    public function getAllowedAttributes(): array;

    /**
     * Get allowed protocols.
     *
     * @return array
     */
    public function getAllowedProtocols(): array;
}
