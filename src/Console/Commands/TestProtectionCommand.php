<?php

namespace KD\XssShield\Console\Commands;

use Illuminate\Console\Command;
use KD\XssShield\Testing\PayloadGenerator;
use KD\XssShield\Facades\XssShield;

class TestProtectionCommand extends Command
{
    protected $signature = 'xss-shield:test 
                            {--policy=moderate : The policy to test}
                            {--payloads=basic : Payload set to use (basic, moderate, comprehensive, all)}
                            {--detailed : Show detailed output}';

    protected $description = 'Test XSS protection with various attack payloads';

    public function handle(): int
    {
        $policy = $this->option('policy');
        $payloadSet = $this->option('payloads');
        $detailed = $this->option('detailed');

        $this->info("Testing XSS Shield with policy: {$policy}");
        $this->newLine();

        $generator = new PayloadGenerator();
        $payloads = $generator->generate($payloadSet);

        $blocked = 0;
        $allowed = 0;
        $total = count($payloads);

        $progressBar = $this->output->createProgressBar($total);
        $progressBar->start();

        foreach ($payloads as $payload) {
            $isSafe = XssShield::isSafe($payload['payload'], $policy);

            if (!$isSafe) {
                $blocked++;
                if ($detailed) {
                    $this->newLine();
                    $this->line("✓ Blocked: {$payload['type']} - {$payload['description']}");
                }
            } else {
                $allowed++;
                if ($detailed) {
                    $this->newLine();
                    $this->warn("✗ Allowed: {$payload['type']} - {$payload['description']}");
                }
            }

            $progressBar->advance();
        }

        $progressBar->finish();
        $this->newLine(2);

        // Display results
        $this->info("Test Results:");
        $this->table(
            ['Metric', 'Count', 'Percentage'],
            [
                ['Total Payloads', $total, '100%'],
                ['Blocked', $blocked, round(($blocked / $total) * 100, 2) . '%'],
                ['Allowed', $allowed, round(($allowed / $total) * 100, 2) . '%'],
            ]
        );

        if ($allowed > 0) {
            $this->warn("Warning: {$allowed} potentially malicious payloads were not blocked!");
            return self::FAILURE;
        }

        $this->info('✓ All attack payloads were successfully blocked!');
        return self::SUCCESS;
    }
}
