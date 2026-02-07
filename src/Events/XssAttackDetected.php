<?php

namespace KD\XssShield\Events;

use Illuminate\Foundation\Events\Dispatchable;
use Illuminate\Queue\SerializesModels;

class XssAttackDetected
{
    use Dispatchable, SerializesModels;

    public array $attackData;

    /**
     * Create a new event instance.
     */
    public function __construct(array $attackData)
    {
        $this->attackData = $attackData;
    }
}
