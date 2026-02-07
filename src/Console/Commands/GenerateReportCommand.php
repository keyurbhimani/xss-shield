<?php

namespace KD\XssShield\Console\Commands;

use Illuminate\Console\Command;
use KD\XssShield\Services\LogService;

class GenerateReportCommand extends Command
{
    protected $signature = 'xss-shield:report 
                            {--period=last-month : Report period}
                            {--format=table : Output format (table, json, csv)}';

    protected $description = 'Generate XSS attack report';

    public function handle(): int
    {
        $period = $this->option('period');
        $format = $this->option('format');

        $this->info("Generating XSS Shield report for: {$period}");
        $this->newLine();

        $logService = app(LogService::class);

        // Calculate date range
        [$from, $to] = $this->getDateRange($period);

        $stats = $logService->getStatistics([
            'from' => $from,
            'to' => $to,
        ]);

        if ($format === 'table') {
            $this->displayTableReport($stats);
        } elseif ($format === 'json') {
            $this->line(json_encode($stats, JSON_PRETTY_PRINT));
        }

        return self::SUCCESS;
    }

    protected function getDateRange(string $period): array
    {
        return match ($period) {
            'today' => [now()->startOfDay(), now()],
            'yesterday' => [now()->subDay()->startOfDay(), now()->subDay()->endOfDay()],
            'last-week' => [now()->subWeek(), now()],
            'last-month' => [now()->subMonth(), now()],
            'last-quarter' => [now()->subQuarter(), now()],
            default => [now()->subMonth(), now()],
        };
    }

    protected function displayTableReport(array $stats): void
    {
        $this->info("Total Attacks: {$stats['total']}");
        $this->newLine();

        if (!empty($stats['by_type'])) {
            $this->info('Attacks by Type:');
            $rows = array_map(fn($item) => [(object) $item->type, (object) $item->count], $stats['by_type']);
            $this->table(['Type', 'Count'], $rows);
        }
    }
}
