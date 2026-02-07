<?php

namespace KD\XssShield\Console\Commands;

use Illuminate\Console\Command;
use KD\XssShield\Facades\XssShield;
use KD\XssShield\Testing\PayloadGenerator;

class BenchmarkCommand extends Command
{
    protected $signature = 'xss-shield:benchmark 
                            {--iterations=1000 : Number of iterations to run}
                            {--policy=moderate : The policy to benchmark}';

    protected $description = 'Benchmark XSS Shield performance';

    public function handle(): int
    {
        $iterations = (int) $this->option('iterations');
        $policy = $this->option('policy');

        $this->info("Running XSS Shield benchmark with {$iterations} iterations...");
        $this->newLine();

        $generator = new PayloadGenerator();
        $testInputs = [
            'simple_text' => 'Hello World',
            'html_content' => '<p>This is <strong>bold</strong> text</p>',
            'malicious_script' => '<script>alert("XSS")</script>',
            'complex_html' => $generator->generate('basic')[0]['payload'],
        ];

        $results = [];

        foreach ($testInputs as $name => $input) {
            $start = microtime(true);
            $memoryStart = memory_get_usage();

            for ($i = 0; $i < $iterations; $i++) {
                XssShield::clean($input, $policy);
            }

            $duration = (microtime(true) - $start) * 1000; // Convert to ms
            $memoryUsed = (memory_get_usage() - $memoryStart) / 1024 / 1024; // Convert to MB

            $results[] = [
                'Input Type' => str_replace('_', ' ', ucfirst($name)),
                'Total Time (ms)' => round($duration, 2),
                'Avg Time (ms)' => round($duration / $iterations, 4),
                'Memory (MB)' => round($memoryUsed, 2),
            ];
        }

        $this->table(
            ['Input Type', 'Total Time (ms)', 'Avg Time (ms)', 'Memory (MB)'],
            $results
        );

        $this->newLine();
        $this->info('✓ Benchmark completed successfully!');

        return self::SUCCESS;
    }
}
